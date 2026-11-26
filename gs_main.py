import network
import espnow
import struct
import sys
import select
import time
import os
import machine
import binascii

MACS = {
    'A': '00:00:00:00:00:00',
    'B': '00:00:00:00:00:00',
    'C': '00:00:00:00:00:00',
    'D': '00:00:00:00:00:00',
}

# ---- 害獣検知の表示（ここを書き換える） ----
# 表示する区間：12個の値の行の後ろに、この順で区間ごとの状態を付ける。
ALERT_SECTIONS = ['A-B', 'A-C', 'A-D', 'B-C', 'B-D', 'C-D']
# 表示時間 [ms]：その区間で通過を検知してから、この時間「害獣を検知」と表示する。新しく検知したら、そこから数え直す。
ALERT_MS = 5000

# ---- 通過の判定の値（実験に合わせてここを書き換える） ----
# 地上局が判定の周期ごとに、GW 経由で届いた最新の12個の値で、6区間を往復2方向ずつ判定する。
# 判定の周期：新しい流れ（s a t b e）は記録中だけ BEACON_MS ごと、旧方式（g r）は0.1秒ごと。
# 基準値の時間 X [秒]：基準値は、その方向の直前この秒数の RSSI の平均（今の値と未受信の0は含めない）。
# その方向を最初に受信してからこの秒数たつまでは判定しない。
PASS_X_S = 10
# 通過1回の時間 Y [秒]：区間として最初に検知した時刻からこの秒数を通過1回とする。
# この秒数たった時点でまだ検知していれば、そこから2回目とする。
PASS_Y_S = 5
# 閾値の境目 [dBm]：方向ごとに、基準値がこの値より大きければ「強いとき」、この値以下なら「弱いとき」の閾値を使う。
# 旧方式（g r）は境目で切り替えず、いつも「強いとき」の閾値を使う。
PASS_SPLIT_DBM = -70
# 強いときの下側閾値 [dB]：基準値 ＞ 境目 のとき、RSSI ≦ 基準値 − この値 なら反応あり。
PASS_LO_DB_HIGH = 2
# 強いときの上側閾値 [dB]：基準値 ＞ 境目 のとき、RSSI ≧ 基準値 ＋ この値 なら反応あり。
PASS_HI_DB_HIGH = 2
# 弱いときの下側閾値 [dB]：基準値 ≦ 境目 のとき、RSSI ≦ 基準値 − この値 なら反応あり。
PASS_LO_DB_LOW = 2
# 弱いときの上側閾値 [dB]：基準値 ≦ 境目 のとき、RSSI ≧ 基準値 ＋ この値 なら反応あり。
PASS_HI_DB_LOW = 2
# 判定ルール：'both' ＝ 2方向とも反応ありで検知、'one' ＝ 2方向のどちらかが反応ありで検知。
PASS_RULE = 'both'

# ---- BEACON（ここを書き換える） ----
# BEACON の周期 [ms]：ノードの BEACON_MS と同じ値にする。
BEACON_MS = 50
# 古い値の時間 [ms]：その送り主の BEACON がこの時間届かなければ、12個の値のうちその3つを 0（未受信）とする（新しい流れだけ）。
STALE_MS = 1000

VERSION = '2.1'
NODES = 'ABCD'
CHANNEL = 6
RECV_TIMEOUT_MS = 50
RX_BUF = 8192
MEASURE_MS = 10000
MEASURE_SHOW_MS = 100
RESULT_HOLD_MS = 5000
ASSIGN_INTERVAL_MS = 100
ASSIGN_KEEP_MS = 1000
FWD_TIMEOUT_MS = 3000
FLUSH_MS = 1000
JUDGE_MS = 100
PASS_X_MS = round(PASS_X_S * 1000)
PASS_Y_MS = round(PASS_Y_S * 1000)
SEND_GAP_MS = 100
GO_SEND_MS = 5000
CMD_SEND_MS = 3000
DESIGNATE_KEEP_MS = 1000
GWSEL_WINDOW_MS = 5000
GWSEL_SHOW_MS = 1000
ASK_MS = 15000
TEST_MS = 10000
LINE_MS = 100

SD_MOUNT = '/sd'
SD_SLOT = 2
SD_SCK = 8
SD_MISO = 9
SD_MOSI = 10
SD_CS = 4
SD_FREQ = 1000000
ERR_NODEV = 19
ERR_NOSPC = 28

START_CODE = 0x02
RESET_CODE = 0xFF
GW_NONE = 7
BCAST = b'\xff' * 6
CODE_GO = 0x10
CODE_DESIGNATE = 0x20
CODE_TEST = 0x30
CODE_REC_ON = 0x40
CODE_REC_OFF = 0x50
CODE_SELECT = 0x60
CODE_MASK = 0xF0
NO_MASK = 0x0F
CMD_NAMES = {CODE_GO: 'GO', CODE_DESIGNATE: 'DESIGNATE', CODE_TEST: 'TEST', CODE_REC_ON: 'REC_ON', CODE_REC_OFF: 'REC_OFF', CODE_SELECT: 'SELECT'}

MODE_OLD = 'old'
MODE_NEW = 'new'
ST_IDLE = '待機'
ST_GO = 'スタート送信中'
ST_SEL = '選定中'
ST_DG = '指名送信中'
ST_DONE = '指名済み'
ST_TEST = '記録試験中'
ST_REC = '記録中'
ST_END = '記録終了送信中'
KEY_NAMES = {'s': 'スタート', 'a': 'GW 指名', 't': '記録試験', 'b': '記録開始', 'e': '記録終了'}
ERR_TEXT = {'LOG OFF: SDCard not supported': 'この地上局は microSD を使えません', 'LOG OFF: no SD card': 'microSD がありません', 'LOG OFF: SD not FAT32': 'microSD が FAT32 ではありません', 'LOG OFF: SD full': 'microSD がいっぱいです', 'LOG OFF: write error': 'microSD に書けません'}
ZEN =dict(zip('0123456789-.ABCD', '０１２３４５６７８９－．ＡＢＣＤ'))

N = len(NODES)
M = N - 1
OTHERS = [[j for j in range(N) if j != i] for i in range(N)]
COLS = ['%s->%s' % (NODES[i], NODES[j]) for i in range(N) for j in OTHERS[i]]
RAW_NAMES = [c for c in NODES] + ['GS']
RAW_HEAD = ['time_ms', 'gw', 'gs_rssi', 'type', 'len', 'hex', 'node_gw']
RAW_COLS = [RAW_HEAD + COLS[i * M:(i + 1) * M] for i in range(N)] + [RAW_HEAD + ['rssi_%d' % (k + 1) for k in range(M)]]
EMPTY = [''] * (1 + M)
MAC_OF = [bytes([int(x, 16) for x in MACS[c].split(':')]) for c in NODES]
ID_OF = {mac: i for i, mac in enumerate(MAC_OF)}
ALERT_PAIRS = [sorted([NODES.index(c) for c in s.split('-')]) for s in ALERT_SECTIONS]
SECTIONS = [(i, j) for i in range(N) for j in range(i + 1, N)]
SEC_DIRS = [(i * M + OTHERS[i].index(j), j * M + OTHERS[j].index(i)) for i, j in SECTIONS]
SEC_NAMES = ['%s-%s' % (NODES[i], NODES[j]) for i, j in SECTIONS]
PASS_HEAD = 'time_s,time_ms,gw,section,rssi_1,base_1,hit_1,rssi_2,base_2,hit_2'

FMT_BEACON = '<B%db' % M
LEN_BEACON = struct.calcsize(FMT_BEACON)


def setup_espnow():
    sta = network.WLAN(network.STA_IF)
    sta.active(True)
    sta.disconnect()
    sta.config(channel=CHANNEL)
    sta.config(pm=sta.PM_NONE)
    e = espnow.ESPNow()
    e.config(rxbuf=RX_BUF)
    e.active(True)
    if not hasattr(e, 'peers_table'):
        print('ERROR: peers_table is not supported by this firmware')
        raise SystemExit
    try:
        e.add_peer(BCAST)
    except OSError:
        pass
    return e


def err_no(e):
    return e.args[0] if e.args else None


def zen(s):
    return ''.join([ZEN.get(c, c) for c in s])


def node_z(i):
    return '―' if i is None else zen(NODES[i])


def log_names(n):
    return ['GS_%03d.csv' % n] + ['GS_%03d_%s.csv' % (n, s) for s in RAW_NAMES] + ['GS_%03d_PASS.csv' % n]


def decode(msg, new=False):
    n = len(msg)
    if n == LEN_BEACON:
        v = struct.unpack(FMT_BEACON, msg)
        h = v[0]
        g = (h >> 2) & 7
        if not h >> 5 and (g < N or g == GW_NONE):
            return h & 3, 'BEACON', v
    elif n == 1 and msg[0] == START_CODE:
        return None, 'START', None
    elif n == 1 and new:
        k = msg[0] & CODE_MASK
        if k in CMD_NAMES and (k not in (CODE_DESIGNATE, CODE_SELECT) or msg[0] & NO_MASK < N):
            return None, CMD_NAMES[k], None
    return None, '?', None


def fields(kind, v):
    if kind == 'BEACON':
        g = (v[0] >> 2) & 7
        return [NODES[g] if g < N else '-'] + [str(x) for x in v[1:1 + M]]
    return EMPTY


def base_text(hit, base):
    return '' if hit is None else '%.1f' % base


def hit_text(hit):
    return '' if hit is None else ('1' if hit else '0')


class Ref:
    def __init__(self):
        self.ts = []
        self.vals = []
        self.total = 0
        self.first = None
        self.ready = False

    def judge(self, now, v, split):
        while self.ts and time.ticks_diff(now, self.ts[0]) > PASS_X_MS:
            self.ts.pop(0)
            self.total -= self.vals.pop(0)
        if not self.ready and self.first is not None and time.ticks_diff(now, self.first) >= PASS_X_MS:
            self.ready = True
        hit = None
        base = 0
        if v != 0 and self.ready and self.ts:
            base = self.total / len(self.ts)
            if split and base <= PASS_SPLIT_DBM:
                lo, hi = PASS_LO_DB_LOW, PASS_HI_DB_LOW
            else:
                lo, hi = PASS_LO_DB_HIGH, PASS_HI_DB_HIGH
            hit = v <= base - lo or v >= base + hi
        if v != 0:
            self.ts.append(now)
            self.vals.append(v)
            self.total += v
            if self.first is None:
                self.first = now
        return hit, base


class Station:
    def __init__(self, e):
        self.e = e
        self.gw = None
        self.last_fwd = None
        self.other_fwd = False
        self.last_assign = time.ticks_add(time.ticks_ms(), -ASSIGN_KEEP_MS)
        self.measuring = False
        self.meas_end = time.ticks_ms()
        self.next_show = time.ticks_ms()
        self.holding = False
        self.hold_end = time.ticks_ms()
        self.sums = [0] * N
        self.counts = [0] * N
        self.latest = [0] * N
        self.vals = [0] * (N * M)
        self.f = None
        self.raw = []
        self.log_t0 = time.ticks_ms()
        self.last_flush = time.ticks_ms()
        self.sd = None
        self.sd_ok = False
        self.alert_at = [None] * len(ALERT_SECTIONS)
        self.refs = [Ref() for _ in range(N * M)]
        self.pass_at = [None] * len(SECTIONS)
        self.next_judge = time.ticks_ms()
        self.pf = None
        self.mode = None
        self.state = ST_IDLE
        self.ask = None
        self.ask_end = time.ticks_ms()
        self.go_no = os.urandom(1)[0] & NO_MASK
        self.burst = None
        self.burst_end = time.ticks_ms()
        self.next_send = time.ticks_ms()
        self.dg = None
        self.next_keep = time.ticks_ms()
        self.sel = [[] for _ in range(N)]
        self.next_gwsel = time.ticks_ms()
        self.test_no = os.urandom(1)[0] & NO_MASK
        self.rec_no = os.urandom(1)[0] & NO_MASK
        self.recorded = False
        self.test_end = time.ticks_ms()
        self.next_line = time.ticks_ms()
        self.val_at = [None] * N
        self.log_no = 0

    def send(self, pkt):
        try:
            self.e.send(BCAST, pkt, False)
        except OSError:
            pass

    def on_command(self, line):
        parts = line.strip().lower().split()
        if not parts:
            return
        key = parts[0]
        if key == 'v':
            self.show_ver()
        elif len(parts) > 1 and key != 'a':
            self.ng('知らないコマンドです')
        elif key in 'gr' and len(key) == 1:
            if self.mode == MODE_NEW:
                self.ng('新しい流れ（s）を使っているので %s は使えません。地上局を再起動すると選び直せます' % key)
            elif self.ask is not None:
                self.ng('確認待ちです。y か n を打ってください')
            else:
                self.old_command(key)
        elif key in 'satbeyn' and len(key) == 1:
            if self.mode == MODE_OLD:
                self.ng('旧方式（g・r）を使っているので %s は使えません。地上局を再起動すると選び直せます' % key)
            else:
                self.new_command(key, parts)
        else:
            self.ng('知らないコマンドです')

    def new_command(self, key, parts):
        if key in 'yn':
            if self.ask is None:
                self.ng('確認待ちのコマンドはありません')
            elif key == 'y':
                self.confirm()
            else:
                self.cancel('')
        elif self.ask is not None:
            self.ng('確認待ちです。y か n を打ってください')
        elif self.burst is not None:
            self.ng('送信中です。終わるまで待ってください')
        elif key == 'e':
            self.command_e()
        elif self.state == ST_REC:
            self.ng('記録中は %s を使えません。e で終えてからにしてください' % key)
        elif key == 's':
            self.ask_for('s', None, 'スタートを送ります（０．１秒ごとに５秒）')
        elif key in 'tb':
            self.command_tb(key)
        elif self.state not in (ST_SEL, ST_DONE, ST_TEST):
            self.ng('a はスタートのあとに使えます')
        elif len(parts) > 2 or (len(parts) == 2 and (len(parts[1]) != 1 or parts[1].upper() not in NODES)):
            self.ng('ノードは %s のどれかです' % ' '.join(NODES))
        else:
            rec = self.recommend()
            g = NODES.index(parts[1].upper()) if len(parts) == 2 else rec
            if g is None:
                self.ng('推薦がありません。a %s のようにノードを選んでください' % NODES[1])
                return
            self.ask_for('a', g, 'GW 指名 %s を送ります（推薦 %s）（０．１秒ごとに３秒、そのあと１秒ごと）' % (node_z(g), node_z(rec)))

    def command_tb(self, key):
        if self.state not in (ST_DONE, ST_TEST):
            self.ng('%s は GW を指名したあとに使えます' % key)
        elif key == 't':
            self.ask_for('t', None, '記録試験を送ります（０．１秒ごとに３秒）')
        else:
            err = self.sd_check()
            pre = '' if err is None else '%s。保存せずに' % err
            self.ask_for('b', None, '%s記録開始を送ります（０．１秒ごとに３秒）' % pre)

    def command_e(self):
        if not self.recorded:
            self.ng('e は記録を始めたあとに使えます')
        elif self.state not in (ST_DONE, ST_TEST, ST_REC):
            self.ng('e は GW を指名したあとに使えます')
        else:
            again = '' if self.state == ST_REC else 'もう一度'
            self.ask_for('e', None, '記録終了を%s送ります（記録 番号%s、０．１秒ごとに３秒）' % (again, zen(str(self.rec_no))))

    def sd_check(self):
        if not hasattr(machine, 'SDCard'):
            return ERR_TEXT['LOG OFF: SDCard not supported']
        msg = self.mount_sd()
        return None if msg is None else ERR_TEXT.get(msg, msg)

    def ask_for(self, key, g, text):
        self.ask = (key, g)
        self.ask_end = time.ticks_add(time.ticks_ms(), ASK_MS)
        print('#ASK %s。y で送信、n でやめる' % text)

    def ask_name(self):
        return KEY_NAMES[self.ask[0]]

    def cancel(self, note):
        name = self.ask_name()
        self.ask = None
        print('#CANCEL %sをやめました%s' % (name, note))

    def confirm(self):
        key, g = self.ask
        self.ask = None
        self.mode = MODE_NEW
        if key == 's':
            self.go_no = (self.go_no + 1) & NO_MASK
            self.gw = None
            self.dg = None
            self.sel = [[] for _ in range(N)]
            self.start_burst(bytes([CODE_GO + self.go_no]), GO_SEND_MS, 'GO')
            print('#SEND スタート 番号%s' % zen(str(self.go_no)))
            self.set_state(ST_GO)
        elif key == 'a':
            self.gw = g
            self.dg = g
            self.start_burst(bytes([CODE_DESIGNATE + g]), CMD_SEND_MS, 'DESIGNATE')
            print('#SEND GW 指名 %s' % node_z(g))
            self.set_state(ST_DG)
        elif key == 't':
            self.test_no = (self.test_no + 1) & NO_MASK
            self.clear_vals()
            self.test_end = time.ticks_add(time.ticks_ms(), CMD_SEND_MS + TEST_MS)
            self.next_line = time.ticks_ms()
            self.start_burst(bytes([CODE_TEST + self.test_no]), CMD_SEND_MS, 'TEST')
            print('#SEND 記録試験 番号%s' % zen(str(self.test_no)))
            self.set_state(ST_TEST)
        elif key == 'b':
            self.rec_no = (self.rec_no + 1) & NO_MASK
            self.recorded = True
            print('#SEND 記録開始 番号%s' % zen(str(self.rec_no)))
            now = time.ticks_ms()
            self.start_log(now)
            if self.f is not None:
                print('#FILE GS_%s に保存を始めました' % zen('%03d' % self.log_no))
            self.clear_vals()
            self.refs = [Ref() for _ in range(N * M)]
            self.pass_at = [None] * len(SECTIONS)
            self.alert_at = [None] * len(ALERT_SECTIONS)
            self.next_judge = now
            self.next_line = now
            self.start_burst(bytes([CODE_REC_ON + self.rec_no]), CMD_SEND_MS, 'REC_ON')
            self.set_state(ST_REC)
        else:
            print('#SEND 記録終了 番号%s' % zen(str(self.rec_no)))
            self.start_burst(bytes([CODE_REC_OFF + self.rec_no]), CMD_SEND_MS, 'REC_OFF')
            self.set_state(ST_END)

    def clear_vals(self):
        self.vals = [0] * (N * M)
        self.val_at = [None] * N

    def cur_vals(self):
        if self.mode != MODE_NEW:
            return self.vals
        now = time.ticks_ms()
        ok = [a is not None and time.ticks_diff(now, a) < STALE_MS for a in self.val_at]
        return [self.vals[i] if ok[i // M] else 0 for i in range(N * M)]

    def log_off(self, text):
        if self.mode == MODE_NEW:
            print('#ERR %s。保存せずに続けます' % ERR_TEXT.get(text, text))
        else:
            print(text)

    def time_text(self, t):
        if self.mode == MODE_NEW:
            d = (t + BEACON_MS // 2) // BEACON_MS * BEACON_MS // 10
            return '%d.%02d' % (d // 100, d % 100)
        d = (t + 50) // 100
        return '%d.%d' % (d // 10, d % 10)

    def start_burst(self, pkt, ms, kind):
        self.burst = (pkt, kind)
        self.burst_end = time.ticks_add(time.ticks_ms(), ms)
        self.next_send = time.ticks_ms()

    def send_new(self, pkt, kind):
        self.send(pkt)
        self.raw_row(N, '', kind, pkt, EMPTY)

    def ng(self, text):
        print('#NG ' + text)

    def set_state(self, s):
        self.state = s
        self.show_state()

    def show_state(self):
        if self.mode == MODE_OLD:
            print('#STATE 旧方式（ノード v１．０） GW %s' % node_z(self.gw))
            return
        s = self.state
        if s == ST_GO:
            s += ' 番号' + zen(str(self.go_no))
        elif s == ST_TEST:
            s += ' 番号' + zen(str(self.test_no))
        elif s in (ST_REC, ST_END):
            s += ' 番号' + zen(str(self.rec_no))
        if self.state in (ST_DG, ST_DONE, ST_TEST, ST_REC, ST_END):
            s += ' GW ' + node_z(self.dg)
        print('#STATE ' + s)

    def show_ver(self):
        print('#VER 地上局 v%s 自由通信方式（新しい流れ s a t b e／ノード v１．０ は g r）' % zen(VERSION))
        self.show_state()

    def prune(self, i, now):
        q = self.sel[i]
        while q and time.ticks_diff(now, q[0][0]) >= GWSEL_WINDOW_MS:
            q.pop(0)

    def gwsel_stats(self):
        now = time.ticks_ms()
        out = []
        for i in range(N):
            self.prune(i, now)
            q = self.sel[i]
            out.append((len(q), sum([r for _, r in q]) / len(q) if q else None))
        return out

    def recommend(self):
        best = None
        for i, (c, a) in enumerate(self.gwsel_stats()):
            if c and (best is None or a > best[1]):
                best = (i, a)
        return None if best is None else best[0]

    def show_gwsel(self):
        stats = self.gwsel_stats()
        parts = []
        for i, (c, a) in enumerate(stats):
            parts.append('%s %s件 %s' % (node_z(i), zen(str(c)), zen('%.1f' % a)) if c else '%s ―' % node_z(i))
        heard = len([1 for c, _ in stats if c])
        print('#GWSEL %s｜台数 %s｜推薦 %s' % ('｜'.join(parts), zen(str(heard)), node_z(self.recommend())))

    def new_update(self):
        now = time.ticks_ms()
        if self.ask is not None and time.ticks_diff(now, self.ask_end) >= 0:
            self.cancel('（１５秒たちました）')
        if self.burst is not None:
            if time.ticks_diff(now, self.burst_end) >= 0:
                self.burst = None
                self.burst_done(now)
            elif time.ticks_diff(now, self.next_send) >= 0:
                self.send_new(*self.burst)
                self.next_send = time.ticks_add(self.next_send, SEND_GAP_MS)
                if time.ticks_diff(now, self.next_send) >= 0:
                    self.next_send = time.ticks_add(now, SEND_GAP_MS)
        elif self.dg is not None and time.ticks_diff(now, self.next_keep) >= 0:
            self.send_new(bytes([CODE_DESIGNATE + self.dg]), 'DESIGNATE')
            self.next_keep = time.ticks_add(self.next_keep, DESIGNATE_KEEP_MS)
            if time.ticks_diff(now, self.next_keep) >= 0:
                self.next_keep = time.ticks_add(now, DESIGNATE_KEEP_MS)
        if self.state == ST_SEL and time.ticks_diff(now, self.next_gwsel) >= 0:
            self.show_gwsel()
            self.next_gwsel = time.ticks_add(self.next_gwsel, GWSEL_SHOW_MS)
            if time.ticks_diff(now, self.next_gwsel) >= 0:
                self.next_gwsel = time.ticks_add(now, GWSEL_SHOW_MS)
        if self.state == ST_TEST and self.burst is None and time.ticks_diff(now, self.test_end) >= 0:
            self.set_state(ST_DONE)
        if self.state in (ST_TEST, ST_REC) and time.ticks_diff(now, self.next_line) >= 0:
            vals = self.cur_vals()
            print(' '.join(['%s:%d' % (COLS[i], vals[i]) for i in range(N * M)]) + (self.alert_text() if self.state == ST_REC else ''))
            self.next_line = time.ticks_add(self.next_line, LINE_MS)
            if time.ticks_diff(now, self.next_line) >= 0:
                self.next_line = time.ticks_add(now, LINE_MS)

    def burst_done(self, now):
        if self.state == ST_GO:
            self.next_gwsel = now
            self.set_state(ST_SEL)
        elif self.state == ST_DG:
            self.next_keep = time.ticks_add(now, DESIGNATE_KEEP_MS)
            self.set_state(ST_DONE)
        elif self.state == ST_END:
            if self.f is not None:
                self.close_log()
                print('#FILE GS_%s を閉じました' % zen('%03d' % self.log_no))
            self.set_state(ST_DONE)

    def old_command(self, cmd):
        t = time.ticks_ms()
        if cmd == 'r':
            if self.gw is not None:
                pkt = bytes([RESET_CODE])
                self.send(pkt)
                self.start_log(t)
                self.raw_row(N, '', 'RESET', pkt, EMPTY, t)
        elif cmd == 'g':
            if not self.measuring:
                self.mode = MODE_OLD
                self.start_measure()

    def mount_sd(self):
        if self.sd_ok:
            try:
                os.listdir(SD_MOUNT)
                return None
            except OSError:
                self.unmount_sd()
        try:
            self.sd = machine.SDCard(slot=SD_SLOT, width=1, sck=machine.Pin(SD_SCK), miso=machine.Pin(SD_MISO), mosi=machine.Pin(SD_MOSI), cs=machine.Pin(SD_CS), freq=SD_FREQ)
            self.sd.info()
        except Exception:
            self.unmount_sd()
            return 'LOG OFF: no SD card'
        try:
            os.mount(self.sd, SD_MOUNT)
        except Exception as e:
            self.unmount_sd()
            if err_no(e) == ERR_NODEV:
                return 'LOG OFF: SD not FAT32'
            return 'LOG OFF: no SD card'
        self.sd_ok = True
        return None

    def unmount_sd(self):
        try:
            os.umount(SD_MOUNT)
        except Exception:
            pass
        if self.sd is not None:
            try:
                self.sd.deinit()
            except Exception:
                pass
        self.sd = None
        self.sd_ok = False

    def start_log(self, t0):
        self.close_log()
        if not hasattr(machine, 'SDCard'):
            self.log_off('LOG OFF: SDCard not supported')
            return
        msg = self.mount_sd()
        if msg:
            self.log_off(msg)
            return
        try:
            names = os.listdir(SD_MOUNT)
            n = 0
            while [s for s in log_names(n) if s in names]:
                n += 1
            self.log_no = n
            files = log_names(n)
            self.f = open('%s/%s' % (SD_MOUNT, files[0]), 'w')
            self.f.write('time_s,gw,' + ','.join(COLS) + '\n')
            for i in range(N + 1):
                self.raw.append(open('%s/%s' % (SD_MOUNT, files[i + 1]), 'w'))
                self.raw[i].write(','.join(RAW_COLS[i]) + '\n')
            self.pf = open('%s/%s' % (SD_MOUNT, files[-1]), 'w')
            self.pf.write(PASS_HEAD + '\n')
            self.f.flush()
            for g in self.raw:
                g.flush()
            self.pf.flush()
        except OSError as e:
            self.log_fail(e)
            return
        self.log_t0 = t0
        self.last_flush = time.ticks_ms()

    def log_fail(self, e):
        self.log_off('LOG OFF: SD full' if err_no(e) == ERR_NOSPC else 'LOG OFF: write error')
        self.close_log()
        self.unmount_sd()

    def write(self, f, s):
        try:
            f.write(s)
        except OSError as e:
            self.log_fail(e)

    def flush_log(self):
        if self.f is None:
            return
        if time.ticks_diff(time.ticks_ms(), self.last_flush) < FLUSH_MS:
            return
        self.last_flush = time.ticks_ms()
        try:
            self.f.flush()
            for g in self.raw:
                g.flush()
            if self.pf is not None:
                self.pf.flush()
        except OSError as e:
            self.log_fail(e)

    def log_row(self, sid, vals):
        if self.f is None:
            return
        self.write(self.f, '%s,%s,%s\n' % (self.time_text(time.ticks_diff(time.ticks_ms(), self.log_t0)), NODES[sid], ','.join([str(x) for x in vals])))

    def raw_row(self, idx, rssi, kind, pkt, extra, at=None):
        if self.f is None:
            return
        if at is None:
            at = time.ticks_ms()
        gw = '-' if self.gw is None else NODES[self.gw]
        hexs = binascii.hexlify(pkt).decode().upper()
        self.write(self.raw[idx], '%d,%s,%s,%s,%d,%s,%s\n' % (time.ticks_diff(at, self.log_t0), gw, rssi, kind, len(pkt), hexs, ','.join(extra)))

    def pass_row(self, now, k, hf, bf, hr, br, vals):
        if self.pf is None:
            return
        f, r = SEC_DIRS[k]
        t = time.ticks_diff(now, self.log_t0)
        gw = '-' if self.gw is None else NODES[self.gw]
        self.write(self.pf, '%s,%d,%s,%s,%d,%s,%s,%d,%s,%s\n' % (self.time_text(t), t, gw, SEC_NAMES[k], vals[f], base_text(hf, bf), hit_text(hf), vals[r], base_text(hr, br), hit_text(hr)))

    def close_log(self):
        for g in [self.f, self.pf] + self.raw:
            if g is None:
                continue
            try:
                g.close()
            except OSError:
                pass
        self.f = None
        self.pf = None
        self.raw = []

    def start_measure(self):
        self.measuring = True
        self.holding = False
        self.meas_end = time.ticks_add(time.ticks_ms(), MEASURE_MS)
        self.next_show = time.ticks_ms()
        self.sums = [0] * N
        self.counts = [0] * N
        self.latest = [0] * N

    def finish_measure(self):
        avgs = [self.sums[i] / self.counts[i] if self.counts[i] else None for i in range(N)]
        best = None
        for i in range(N):
            if avgs[i] is not None and (best is None or avgs[i] > avgs[best]):
                best = i
        if best is None:
            self.start_measure()
            return
        self.measuring = False
        vals = ['%s:%s' % (NODES[i], '--' if avgs[i] is None else '%.1f' % avgs[i]) for i in range(N)]
        print('GW:%s %s' % (NODES[best], ' '.join(vals)))
        self.holding = True
        self.hold_end = time.ticks_add(time.ticks_ms(), RESULT_HOLD_MS)
        self.gw = best
        self.last_fwd = None
        self.other_fwd = False
        self.last_assign = time.ticks_add(time.ticks_ms(), -ASSIGN_KEEP_MS)

    def show_measure(self):
        if time.ticks_diff(time.ticks_ms(), self.next_show) < 0:
            return
        print(' '.join(['%s:%d' % (NODES[i], self.latest[i]) for i in range(N)]))
        self.next_show = time.ticks_add(self.next_show, MEASURE_SHOW_MS)
        if time.ticks_diff(time.ticks_ms(), self.next_show) > MEASURE_SHOW_MS:
            self.next_show = time.ticks_add(time.ticks_ms(), MEASURE_SHOW_MS)

    def judge(self):
        if self.mode == MODE_NEW and self.state != ST_REC:
            return
        gap = BEACON_MS if self.mode == MODE_NEW else JUDGE_MS
        if time.ticks_diff(time.ticks_ms(), self.next_judge) < 0:
            return
        self.next_judge = time.ticks_add(self.next_judge, gap)
        if time.ticks_diff(time.ticks_ms(), self.next_judge) > gap:
            self.next_judge = time.ticks_add(time.ticks_ms(), gap)
        now = time.ticks_ms()
        vals = self.cur_vals()
        res = [self.refs[d].judge(now, vals[d], self.mode == MODE_NEW) for d in range(N * M)]
        for k in range(len(SECTIONS)):
            f, r = SEC_DIRS[k]
            hf, bf = res[f]
            hr, br = res[r]
            if self.pass_at[k] is not None and time.ticks_diff(now, self.pass_at[k]) >= PASS_Y_MS:
                self.pass_at[k] = None
            on = (hf or hr) if PASS_RULE == 'one' else (hf and hr)
            if on and self.pass_at[k] is None:
                self.pass_at[k] = now
                for i, p in enumerate(ALERT_PAIRS):
                    if p == list(SECTIONS[k]):
                        self.alert_at[i] = now
                self.pass_row(now, k, hf, bf, hr, br, vals)

    def alert_text(self):
        now = time.ticks_ms()
        out = ''
        for i, s in enumerate(ALERT_SECTIONS):
            a = self.alert_at[i]
            if a is not None and time.ticks_diff(now, a) >= ALERT_MS:
                self.alert_at[i] = None
            out += '｜%s %s' % (s, '―' if self.alert_at[i] is None else '害獣を検知')
        return ' ' + out

    def on_recv(self, mac, msg):
        m = bytes(mac)
        sid = ID_OF.get(m)
        if sid is None:
            return
        msg = bytes(msg)
        if len(msg) == 1 and msg[0] == CODE_SELECT + sid:
            p = self.e.peers_table.get(m)
            if p is not None:
                self.sel[sid].append((time.ticks_ms(), p[0]))
                self.prune(sid, time.ticks_ms())
        origin, kind, v = decode(msg, self.mode == MODE_NEW)
        if self.measuring and kind == 'BEACON' and origin == sid:
            p = self.e.peers_table.get(m)
            if p is not None:
                self.sums[sid] += p[0]
                self.counts[sid] += 1
                self.latest[sid] = p[0]
        if sid != self.gw:
            if self.gw is not None and origin is not None and origin != sid:
                self.other_fwd = True
            return
        if origin is not None and origin != sid:
            self.last_fwd = time.ticks_ms()
        p = self.e.peers_table.get(m)
        self.raw_row(sid if origin is None else origin, '' if p is None else str(p[0]), kind, msg, fields(kind, v))
        if kind == 'BEACON':
            b = origin * M
            for k in range(M):
                self.vals[b + k] = v[1 + k]
            if self.mode == MODE_NEW:
                self.val_at[origin] = time.ticks_ms()
                self.log_row(sid, self.cur_vals())
                return
            self.log_row(sid, self.vals)
            if self.measuring or self.holding:
                return
            print(' '.join(['%s:%d' % (COLS[i], self.vals[i]) for i in range(N * M)]) + self.alert_text())

    def need_assign(self):
        if self.other_fwd or self.last_fwd is None:
            return True
        return time.ticks_diff(time.ticks_ms(), self.last_fwd) >= FWD_TIMEOUT_MS

    def update(self):
        self.judge()
        if self.measuring and time.ticks_diff(time.ticks_ms(), self.meas_end) >= 0:
            self.finish_measure()
        if self.measuring:
            self.show_measure()
        if self.holding and time.ticks_diff(time.ticks_ms(), self.hold_end) >= 0:
            self.holding = False
        self.flush_log()
        self.new_update()
        if self.mode == MODE_NEW or self.gw is None:
            return
        gap = ASSIGN_INTERVAL_MS if self.need_assign() else ASSIGN_KEEP_MS
        if time.ticks_diff(time.ticks_ms(), self.last_assign) < gap:
            return
        pkt = bytes([self.gw])
        self.send(pkt)
        self.raw_row(N, '', 'ASSIGN', pkt, EMPTY)
        self.other_fwd = False
        self.last_assign = time.ticks_ms()


def main():
    e = setup_espnow()
    st = Station(e)
    st.show_ver()
    keys = select.poll()
    keys.register(sys.stdin, select.POLLIN)
    try:
        while True:
            if keys.poll(0):
                st.on_command(sys.stdin.readline())
            mac, msg = e.recv(RECV_TIMEOUT_MS)
            if msg:
                st.on_recv(mac, msg)
            st.update()
    finally:
        st.close_log()


main()
