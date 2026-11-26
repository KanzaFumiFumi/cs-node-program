import network
import espnow
import struct
import time
import os

NODE_ID = 'A'

MACS = {
    'A': '00:00:00:00:00:00',
    'B': '00:00:00:00:00:00',
    'C': '00:00:00:00:00:00',
    'D': '00:00:00:00:00:00',
}

GS_MAC = '00:00:00:00:00:00'

# ---- BEACON（ここを書き換える） ----
# BEACON の周期 [ms]：記録試験と記録のあいだ、この周期で BEACON を出し、記録中は毎回1行保存する。地上局の BEACON_MS と同じ値にする。
BEACON_MS = 50
# 古い値の時間 [ms]：その相手から最後に受けてからこの時間たった値は、BEACON に 0（未受信）として載せる。
STALE_MS = 1000

VERSION = '2.1'
NODES = 'ABCD'
CHANNEL = 6
RECV_MS = 10
SEND_MS = 100
RELAY_MS = 5000
TEST_MS = 10000
FLUSH_MS = 1000
MIN_FREE_BYTES = 16 * 1024
LOG_CHECK_ROWS = 20

CODE_GO = 0x10
CODE_DESIGNATE = 0x20
CODE_TEST = 0x30
CODE_REC_ON = 0x40
CODE_REC_OFF = 0x50
CODE_SELECT = 0x60
CODE_MASK = 0xF0
NO_MASK = 0x0F
CMD_NAMES = {CODE_GO: 'GO', CODE_DESIGNATE: 'DESIGNATE', CODE_TEST: 'TEST', CODE_REC_ON: 'REC_ON', CODE_REC_OFF: 'REC_OFF'}
GW_NONE = 7
BCAST = b'\xff' * 6

ST_WAIT0 = '待機０'
ST_RELAY = '中継'
ST_SELECT = '選定'
ST_WAIT1 = '待機１'
ST_TEST = '試験'
ST_REC = '記録'
ZEN = dict(zip('0123456789-.ABCD', '０１２３４５６７８９－．ＡＢＣＤ'))

N = len(NODES)
M = N - 1
ME = NODES.index(NODE_ID)
MAC_OF = [bytes([int(x, 16) for x in MACS[c].split(':')]) for c in NODES]
ID_OF = {mac: i for i, mac in enumerate(MAC_OF)}
GS_MAC_B = bytes([int(x, 16) for x in GS_MAC.split(':')])
COLS = ['%s->%s' % (NODE_ID, NODES[j]) for j in range(N) if j != ME]
PARTNERS = [j for j in range(N) if j != ME]

FMT_BEACON = '<B%db' % M
LEN_BEACON = struct.calcsize(FMT_BEACON)


def zen(s):
    return ''.join([ZEN.get(c, c) for c in s])


def free_bytes():
    st = os.statvfs('/')
    return st[0] * st[3]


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
        self.test_no = None
        self.rec_no = None
        self.relay_pkt = b''
        self.relay_end = time.ticks_ms()
        self.next_send = time.ticks_ms()
        self.prev = ST_WAIT0
        self.test_end = time.ticks_ms()
        self.base = time.ticks_ms()
        self.t0 = time.ticks_ms()
        self.heard = [None] * N
        self.logged = [None] * N
        self.f = None
        self.fname = ''
        self.log_rows = 0
        self.last_flush = time.ticks_ms()
        self.shown = ''
        self.seen = set()
        self.pend = []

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
        elif self.state == ST_TEST:
            s += ' 番号' + zen(str(self.test_no))
        elif self.state == ST_REC:
            s += ' 番号' + zen(str(self.rec_no)) + ' ' + (zen(self.fname) if self.f is not None else '保存なし')
        s += ' GW ' + ('―' if self.gw is None else zen(NODES[self.gw]))
        if s != self.shown:
            print(s)
            self.shown = s

    def start_log(self):
        self.close_log()
        try:
            if free_bytes() < MIN_FREE_BYTES:
                return
            names = os.listdir()
            n = 0
            while '%s_%03d.csv' % (NODE_ID, n) in names:
                n += 1
            self.fname = '%s_%03d' % (NODE_ID, n)
            self.f = open(self.fname + '.csv', 'w')
            self.f.write('time_ms,' + ','.join(COLS) + ',cmd,no,from\n')
            for at, c, src in self.pend:
                self.f.write(self.cmd_text(at, c, src))
            self.pend = []
            self.f.flush()
        except OSError:
            self.close_log()
            return
        self.log_rows = 0
        self.last_flush = time.ticks_ms()

    def close_log(self):
        if self.f is None:
            return
        try:
            self.f.close()
        except OSError:
            pass
        self.f = None
        self.seen = set()
        self.pend = []

    def cmd_text(self, at, c, src):
        k = c & CODE_MASK
        no = NODES[c & NO_MASK] if k == CODE_DESIGNATE else str(c & NO_MASK)
        return '%d%s,%s,%s,%s\n' % (time.ticks_diff(at, self.t0), ',' * M, CMD_NAMES[k], no, src)

    def note(self, c, src, now):
        if c in self.seen:
            return
        self.seen.add(c)
        if self.f is None:
            self.pend.append((now, c, src))
            return
        try:
            self.f.write(self.cmd_text(now, c, src))
        except OSError:
            self.close_log()
            self.show()

    def log_row(self, now):
        if self.f is None:
            return
        cells = []
        for j in PARTNERS:
            h = self.heard[j]
            if h is None or h == self.logged[j] or time.ticks_diff(h, self.t0) < 0:
                cells.append('')
                continue
            p = self.e.peers_table.get(MAC_OF[j])
            cells.append('' if p is None else str(p[0]))
            self.logged[j] = h
        try:
            self.f.write('%d,%s%s\n' % (time.ticks_diff(now, self.t0), ','.join(cells), ',' * M))
            self.log_rows += 1
            if time.ticks_diff(now, self.last_flush) >= FLUSH_MS:
                self.f.flush()
                self.last_flush = now
            low = self.log_rows % LOG_CHECK_ROWS == 0 and free_bytes() < MIN_FREE_BYTES
        except OSError:
            self.close_log()
            self.show()
            return
        if low:
            self.close_log()
            self.show()

    def own_values(self, now):
        out = []
        for j in PARTNERS:
            h = self.heard[j]
            p = self.e.peers_table.get(MAC_OF[j])
            if p is None or h is None or time.ticks_diff(h, self.base) < 0 or time.ticks_diff(now, h) >= STALE_MS:
                out.append(0)
            else:
                out.append(p[0])
        return out

    def begin_beacon(self, state):
        self.state = state
        self.next_send = time.ticks_ms()

    def on_go(self, c):
        if c & NO_MASK == self.go_no:
            return
        self.go_no = c & NO_MASK
        self.close_log()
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

    def on_test(self, c):
        if c & NO_MASK == self.test_no:
            return
        self.test_no = c & NO_MASK
        if self.state == ST_REC:
            return
        self.test_end = time.ticks_add(time.ticks_ms(), TEST_MS)
        if self.state == ST_TEST:
            return
        self.prev = self.state
        self.base = time.ticks_ms()
        self.begin_beacon(ST_TEST)

    def on_rec_on(self, c, now):
        if c & NO_MASK == self.rec_no:
            return
        self.rec_no = c & NO_MASK
        self.close_log()
        self.t0 = now
        self.base = self.t0
        self.logged = [None] * N
        self.begin_beacon(ST_REC)
        self.start_log()

    def on_rec_off(self, c):
        if self.state != ST_REC or c & NO_MASK != self.rec_no:
            return
        self.close_log()
        self.state = ST_WAIT1

    def on_recv(self, mac, msg):
        m = bytes(mac)
        n = len(msg)
        from_gs = m == GS_MAC_B
        if not from_gs:
            sid = ID_OF.get(m)
            if sid is None or sid == ME:
                return
            self.heard[sid] = time.ticks_ms()
            if n == LEN_BEACON:
                if self.gw == ME:
                    self.forward(msg)
                return
        if n != 1:
            return
        c = msg[0]
        k = c & CODE_MASK
        now = time.ticks_ms()
        src = 'GS' if from_gs else NODES[sid]
        cmd = k in CMD_NAMES and (k != CODE_DESIGNATE or c & NO_MASK < N)
        if cmd:
            self.note(c, src, now)
        if from_gs and self.gw == ME and k in (CODE_TEST, CODE_REC_ON, CODE_REC_OFF):
            self.send(bytes([c]))
        if k == CODE_GO:
            self.on_go(c)
        elif k == CODE_DESIGNATE and c & NO_MASK < N:
            self.on_designate(c, from_gs)
        elif k == CODE_TEST:
            self.on_test(c)
        elif k == CODE_REC_ON:
            self.on_rec_on(c, now)
        elif k == CODE_REC_OFF:
            self.on_rec_off(c)
        if cmd:
            self.note(c, src, now)
        self.show()

    def update(self):
        now = time.ticks_ms()
        if self.state == ST_RELAY and time.ticks_diff(now, self.relay_end) >= 0:
            self.state = ST_SELECT if self.gw is None else ST_WAIT1
            self.next_send = now
            self.show()
        if self.state == ST_TEST and time.ticks_diff(now, self.test_end) >= 0:
            self.state = ST_WAIT1 if self.prev == ST_SELECT and self.gw is not None else self.prev
            self.next_send = now
            self.show()
            self.update()
            return
        if self.state in (ST_WAIT0, ST_WAIT1):
            return
        if time.ticks_diff(now, self.next_send) < 0:
            return
        gap = SEND_MS
        if self.state == ST_RELAY:
            self.send(self.relay_pkt)
        elif self.state == ST_SELECT:
            self.send(bytes([CODE_SELECT + ME]))
        else:
            gap = BEACON_MS
            g = GW_NONE if self.gw is None else self.gw
            self.send(struct.pack(FMT_BEACON, ME | (g << 2), *self.own_values(now)))
            if self.state == ST_REC:
                self.log_row(now)
        self.next_send = time.ticks_add(self.next_send, gap)
        if time.ticks_diff(now, self.next_send) >= 0:
            self.next_send = time.ticks_add(now, gap)


def main():
    e = setup_espnow()
    node = Node(e)
    print('#VER ノード %s v%s 自由通信方式' % (zen(NODE_ID), zen(VERSION)))
    node.show()
    try:
        while True:
            mac, msg = e.recv(RECV_MS)
            if msg:
                node.on_recv(mac, msg)
            node.update()
    finally:
        node.close_log()


main()
