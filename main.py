import network
import espnow
import struct
import time

NODE_ID = 'A'

MACS = {
    'A': '00:00:00:00:00:00',
    'B': '00:00:00:00:00:00',
    'C': '00:00:00:00:00:00',
    'D': '00:00:00:00:00:00',
}

GS_MAC = '00:00:00:00:00:00'

VERSION = '2.0'
NODES = 'ABCD'
CHANNEL = 6
RECV_MS = 10
SEND_MS = 100
RELAY_MS = 5000

CODE_GO = 0x10
CODE_DESIGNATE = 0x20
CODE_SELECT = 0x60
CODE_MASK = 0xF0
NO_MASK = 0x0F
BCAST = b'\xff' * 6

ST_WAIT0 = '待機０'
ST_RELAY = '中継'
ST_SELECT = '選定'
ST_WAIT1 = '待機１'
ZEN = dict(zip('0123456789-.ABCD', '０１２３４５６７８９－．ＡＢＣＤ'))

N = len(NODES)
M = N - 1
ME = NODES.index(NODE_ID)
MAC_OF = [bytes([int(x, 16) for x in MACS[c].split(':')]) for c in NODES]
ID_OF = {mac: i for i, mac in enumerate(MAC_OF)}
GS_MAC_B = bytes([int(x, 16) for x in GS_MAC.split(':')])

FMT_BEACON = '<B%db' % M
LEN_BEACON = struct.calcsize(FMT_BEACON)


def zen(s):
    return ''.join([ZEN.get(c, c) for c in s])


def setup_espnow():
    sta = network.WLAN(network.STA_IF)
    sta.active(True)
    sta.disconnect()
    sta.config(channel=CHANNEL)
    sta.config(pm=sta.PM_NONE)
    e = espnow.ESPNow()
    e.active(True)
    if not hasattr(e, 'peers_table'):
        print('ERROR: peers_table is not supported by this firmware')
        raise SystemExit
    try:
        e.add_peer(BCAST)
    except OSError:
        pass
    try:
        e.add_peer(GS_MAC_B)
    except (OSError, ValueError):
        pass
    return e


class Node:
    def __init__(self, e):
        self.e = e
        self.state = ST_WAIT0
        self.gw = None
        self.go_no = None
        self.relay_pkt = b''
        self.relay_end = time.ticks_ms()
        self.next_send = time.ticks_ms()
        self.shown = ''

    def send(self, pkt):
        try:
            self.e.send(BCAST, pkt, False)
        except OSError:
            pass

    def forward(self, pkt):
        try:
            self.e.send(GS_MAC_B, pkt, False)
        except OSError:
            pass

    def show(self):
        s = '#STATE ' + self.state
        if self.state == ST_RELAY:
            s += ' 番号' + zen(str(self.go_no))
        s += ' GW ' + ('―' if self.gw is None else zen(NODES[self.gw]))
        if s != self.shown:
            print(s)
            self.shown = s

    def on_go(self, c):
        if c & NO_MASK == self.go_no:
            return
        self.go_no = c & NO_MASK
        self.gw = None
        self.state = ST_RELAY
        self.relay_pkt = bytes([c])
        self.relay_end = time.ticks_add(time.ticks_ms(), RELAY_MS)
        self.next_send = time.ticks_ms()

    def on_designate(self, c, from_gs):
        self.gw = c & NO_MASK
        if from_gs and self.gw == ME:
            self.send(bytes([c]))
        if self.state == ST_SELECT:
            self.state = ST_WAIT1

    def on_recv(self, mac, msg):
        m = bytes(mac)
        n = len(msg)
        from_gs = m == GS_MAC_B
        if not from_gs:
            sid = ID_OF.get(m)
            if sid is None or sid == ME:
                return
            if n == LEN_BEACON:
                if self.gw == ME:
                    self.forward(msg)
                return
        if n != 1:
            return
        c = msg[0]
        if c & CODE_MASK == CODE_GO:
            self.on_go(c)
        elif c & CODE_MASK == CODE_DESIGNATE and c & NO_MASK < N:
            self.on_designate(c, from_gs)
        self.show()

    def update(self):
        now = time.ticks_ms()
        if self.state == ST_RELAY and time.ticks_diff(now, self.relay_end) >= 0:
            self.state = ST_SELECT if self.gw is None else ST_WAIT1
            self.next_send = now
            self.show()
        if self.state == ST_RELAY:
            pkt = self.relay_pkt
        elif self.state == ST_SELECT:
            pkt = bytes([CODE_SELECT + ME])
        else:
            return
        if time.ticks_diff(now, self.next_send) < 0:
            return
        self.send(pkt)
        self.next_send = time.ticks_add(self.next_send, SEND_MS)
        if time.ticks_diff(now, self.next_send) >= 0:
            self.next_send = time.ticks_add(now, SEND_MS)


def main():
    e = setup_espnow()
    node = Node(e)
    print('#VER ノード %s v%s 自由通信方式' % (zen(NODE_ID), zen(VERSION)))
    node.show()
    while True:
        mac, msg = e.recv(RECV_MS)
        if msg:
            node.on_recv(mac, msg)
        node.update()


main()
