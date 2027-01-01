#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/closed_loop_permission_trace.txt -- every condition of the closed-loop permission
byte [7452] and the hold after a fuel cut [7464] (Batch 10 row 25, corrections item 220).

    python3 scripts/trace/emu_closed_loop_permission.py          (about 20 s)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.

  I1  code and constants are the same in the three bins
  M1  0x03161E against a model written from the listing: [7450] [7451] [7452] [7453] on random states, three bins
  G1  all conditions held -> [7452] = 1; each condition broken alone -> 0
  K1  0x031A6A against a model: the hold counter [7464] and its four flags over random cut / resume histories
  K2  the hold after a cut: firings until [7464] = 0, by rpm, with the pedal closed / opened and with the front sensor recovering
  R1  0x03988E: the +0.15 fuel term [7BCC] is on while the hold runs and the rear sensor still reads lean
  Z1  0x033DBE: [77F4] is 0 on every random call
  N1  negative control: on a copy with the reload value 0x0CBBDE = 0 the hold never starts
"""
import hashlib
import os
import random
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import desc_types as D        # noqa: E402
import sh2e_emu as E          # noqa: E402

BINS = {'20.19c': ('rom/AE5L600L 20g rev 20.19c.bin', '92cae8275cd4f9b473a3a9e36efe6449'),
        'stock': ('rom/ae5l600l.bin', 'a8ea39d447f977e270e27ee670243c88'),
        '20.19e': ('rom/AE5L600L 20g rev 20.19e.bin', '8218227088515ae8565b136be6377e73')}
ROMS = {}
for _k, (_p, _m) in BINS.items():
    ROMS[_k] = open(os.path.join(REPO, _p), 'rb').read()
    assert hashlib.md5(ROMS[_k]).hexdigest() == _m, _k
C = ROMS['20.19c']
RNG = random.Random(220)
FAILS, CALLS = [], [0]
f2b = lambda x: struct.unpack('>I', struct.pack('>f', x))[0]
b2f = lambda b: struct.unpack('>f', struct.pack('>I', b))[0]
r32 = lambda x: b2f(f2b(x))
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def wf(e, a, x):
    e.write(A(a), 4, f2b(x))


def wb(e, a, x):
    e.write(A(a), 1, x)


rb = lambda e, a: e.read(A(a), 1)


def call(e, a):
    CALLS[0] += 1
    e.steps = 0
    e.call(a, max_steps=20000)


same = all(R[a:b] == C[a:b] for R in ROMS.values() for a, b in ((0x31528, 0x31C10), (0x33DBE, 0x33FA0), (0x6394C, 0x6397C), (0xCBE64, 0xCBEBC),
                                                              (0xCBBD6, 0xCBBE0), (0xCBDA6, 0xCBDA8), (0xACDF4, 0xACE0C), (0xCBFD0, 0xCBFEC)))
TA, TB = (D.read_table(C, x) for x in (0xACDF4, 0xACE00))
same &= all(D.read_table(R, x)['values'] == t['values'] for R in ROMS.values() for x, t in ((0xACDF4, TA), (0xACE00, TB)))
report('I1', same, 'code, pointer tables, thresholds and both start-delay tables identical in 20.19c, stock, 20.19e')

# ---- 0x03161E
FLT = {0x6350: 'ect', 0x6354: 'startkey', 0x6898: 'atm', 0x620C: 'map', 0x6624: 'rpm', 0x77DC: 'x77DC', 0x7BA8: 'x7BA8', 0x7800: 'x7800',
       0x77C0: 'x77C0', 0x77C8: 'tgt', 0x798C: 'ol', 0x7A20: 'x7A20'}
BYT = {0x7828: 'b7828', 0x7829: 'b7829', 0xA56B: 'a56b', 0xACF0: 'acf0', 0x61F4: 'b61F4', 0x65F6: 'stop', 0x7D18: 'cuthold', 0x7464: 'hold',
       0x7BB0: 'b7BB0'}
GOOD = dict(ect=85.0, startkey=90.0, atm=760.0, map=350.0, rpm=2500.0, x77DC=-0.01, x7BA8=0.0, x7800=0.0, x77C0=1.0, tgt=1.0, ol=0.0,
            x7A20=0.0, b7828=0, b7829=0, a56b=0, acf0=1, b61F4=0, stop=0, cuthold=0, hold=0, b7BB0=0, passes=5000)


def put(e, s):
    for a, k in FLT.items():
        wf(e, a, s[k])
    for a, k in BYT.items():
        wb(e, a, s[k])
    e.write(A(0x67EC), 2, s['passes'])


class Model:
    """latches start as in zeroed RAM"""
    def __init__(self):
        self.h = dict.fromkeys(('vac', 'low', 'map', 'pa', 'pb', 'ca', 'cb', 'c5', 'c6'), 0)

    def step(self, s, ta, tb):
        h = self.h
        v = r32(r32(s['atm']) - r32(s['map']))
        h['vac'] = 1 if not v > 570 else 0 if v > 580 else h['vac']
        h['low'] = 1 if not s['rpm'] > 1000 else 0 if s['rpm'] > 1100 else h['low']
        h['map'] = 1 if not 3000 > s['map'] else 0 if 2980 > s['map'] else h['map']
        if h['pa'] == 1 and s['a56b'] == 0:
            h['ca'] = 0
        elif h['ca'] < 4:
            h['ca'] += 1
        if h['pb'] == 0 and s['acf0'] == 1:
            h['cb'] = 0
        elif h['cb'] < 4:
            h['cb'] += 1
        h['pa'], h['pb'] = s['a56b'], s['acf0']
        settled = h['ca'] >= 4 and h['cb'] >= 4
        h['c5'] = 0 if 0.5 > s['x77C0'] else 1
        h['c6'] = 1 if 5.0 > s['x77C0'] else 0
        e14 = s['b7828'] == 0 or (h['c5'] and h['c6'])
        if s['b61F4'] & 8:
            return 0, 0, 0, 0
        need = ta if s['b7829'] == 0 else tb if s['b7829'] == 1 else None
        a = (not -15 > s['ect'] and need is not None and s['passes'] >= need and abs(s['ol']) <= 2 ** -15 and abs(s['x7A20']) <= 2 ** -8
             and s['cuthold'] == 0 and s['tgt'] > -1)
        b = (h['vac'] or h['low'] or h['map']) and s['stop'] != 1 and s['hold'] == 0
        lim = r32(0.11) > r32(s['x7BA8'])
        m52 = a and b and lim and s['b7BB0'] == 0 and settled and e14
        m50 = a and s['stop'] != 1 and s['b7828'] == 0
        m51 = a and b and s['b7828'] == 0
        x, y = r32(s['x77DC']), r32(s['x7800'])
        m53 = a and b and lim and not r32(-0.03) > x and 0 > x and not -5 > y and 5 > y and settled
        return tuple(int(bool(q)) for q in (m50, m51, m52, m53))


def delays(e):
    return e.read(A(0x7454), 2), e.read(A(0x7456), 2)


def lin(t, x):                             # independent of the ROM routine; table points only are used for the check
    i = t['axes']['x'].index(x)
    return int(t['values'][i])


n = bad = ones = 0
for R in ROMS.values():
    e, m = E.Emu(R), Model()
    s = dict(GOOD)
    for k in range(700):
        if RNG.random() < 0.35:
            s = dict(GOOD)
        for key in RNG.sample(list(GOOD), RNG.choice((0, 0, 1, 1, 2))):
            s[key] = {'ect': RNG.choice((-20.0, -15.0, 85.0)), 'startkey': RNG.choice(TA['axes']['x']), 'atm': RNG.uniform(600, 780),
                      'map': RNG.choice((150.0, 185.0, 400.0, 2990.0, 3001.0)), 'rpm': RNG.uniform(700, 1300), 'x77DC': RNG.choice((-0.031, -0.03, -0.01, 0.0, 0.1)),
                      'x7BA8': RNG.choice((0.0, 0.1, 0.11, 0.2)), 'x7800': RNG.uniform(-7, 7), 'x77C0': RNG.choice((0.4, 0.5, 1.0, 1.2, 5.0)),
                      'tgt': RNG.choice((1.0, -1.0, -2.0)), 'ol': RNG.choice((0.0, 2 ** -15, 2 ** -14, 0.1)), 'x7A20': RNG.choice((0.0, 2 ** -8, 0.1)),
                      'b7828': RNG.choice((0, 1)), 'b7829': RNG.choice((0, 1, 2)), 'a56b': RNG.choice((0, 1)), 'acf0': RNG.choice((0, 1)),
                      'b61F4': RNG.choice((0, 8, 0xF7)), 'stop': RNG.choice((0, 1)), 'cuthold': RNG.choice((0, 1)), 'hold': RNG.choice((0, 1, 144)),
                      'b7BB0': RNG.choice((0, 1)), 'passes': RNG.choice((0, 392, 393, 1311, 2588, 12717, 12718, 60000))}[key]
        put(e, s)
        call(e, 0x3161E)
        got = tuple(rb(e, 0x7450 + j) for j in range(4))
        want = m.step(s, lin(TA, s['startkey']), lin(TB, s['startkey']))
        n += 1
        bad += got != want
        ones += want[2]
report('M1', bad == 0 and 100 < ones < n - 100, f'0x03161E: {n} random passes, [7450]..[7453] equal the model on all but {bad}; [7452] = 1 on {ones}')

BREAK = {'coolant below -15 C': dict(ect=-16.0), 'start delay not over': dict(passes=392), 'open-loop enrichment [798C]': dict(ol=0.01),
         '[7A20] above 1/256': dict(x7A20=0.01), 'fuel cut now or < 1 s ago [7D18]': dict(cuthold=1), 'engine stopped': dict(stop=1),
         'hold after a cut [7464]': dict(hold=1), 'vacuum over 580 above 1100 rpm': dict(map=150.0), '[7BA8] at 0.11': dict(x7BA8=0.12),
         'rear-O2 byte [7BB0]': dict(b7BB0=1), 'bit 3 of [61F4]': dict(b61F4=8), '[A56B] just ended': dict(a56b=0)}
ok = True
for R in ROMS.values():
    for nm, chg in BREAK.items():
        e = E.Emu(R)
        base = dict(GOOD, a56b=1) if 'A56B' in nm else GOOD
        for _ in range(8):
            put(e, base)
            call(e, 0x3161E)
        on = rb(e, 0x7452)
        put(e, dict(base, **chg))
        call(e, 0x3161E)
        if not (on == 1 and rb(e, 0x7452) == 0):
            ok = False
            print('   broke', nm, on, rb(e, 0x7452))
report('G1', ok, f'all held: [7452] = 1; each of {len(BREAK)} conditions broken alone: 0 (three bins)')

# ---- 0x031A6A
STEP = D.read_table(C, 0xAC450)


class Hold:
    def __init__(self):
        self.tier = self.n = self.back = self.lean = self.plean = self.used = 0

    def step(self, tier, cut, lam, plate, step):
        if cut == 1:
            self.lean = 1 if not r32(1.15) > r32(lam) else self.lean
        elif r32(1.0498) > r32(lam):
            self.lean = 0
        if self.lean == 0 and self.plean == 1:
            self.back = 1
        if tier == 0 and self.tier != 0 and cut == 1:
            pass
        elif (tier == 0 and cut == 1) or tier >= 2:
            self.n, self.used = 144, 0
        elif cut:
            pass
        elif self.back:
            self.n = self.back = 0
        elif self.used == 0 and not 1.5 > plate:
            self.n, self.used = (self.n - step if self.n >= step else 0), 1
        elif self.n > 0:
            self.n -= 1
        if self.n == 0:
            self.back = 0
        self.tier, self.plean = tier, self.lean


def fire(e, tier, cut, lam, plate, rpm):
    wb(e, 0x65F0, RNG.choice((0, 6, 12, 18)))
    wb(e, 0x7C9A, tier)
    wb(e, 0x7C68, cut)
    wf(e, 0x653C, lam)
    wf(e, 0x62F8, plate)
    wf(e, 0x6624, rpm)
    call(e, 0x31A6A)


n = bad = big = 0
for R in ROMS.values():
    e, h = E.Emu(R), Hold()
    cut = tier = 0
    for k in range(900):
        if RNG.random() < 0.06:
            cut = 1 - cut
            tier = RNG.choice((0, 1, 2, 4)) if cut else 0
        elif cut and RNG.random() < 0.2:
            tier = RNG.choice((0, 1, 2, 4))
        rpm = RNG.choice((1000.0, 2000.0, 4000.0, 5000.0))
        lam = RNG.choice((0.98, 1.04, 1.06, 1.1, 1.2, 1.3)) if RNG.random() < 0.1 else (1.3 if cut else 1.06)
        plate = RNG.choice((0.0, 0.0, 0.0, 1.5, 6.0))
        fire(e, tier, cut, lam, plate, rpm)
        h.step(tier, cut, lam, plate, int(STEP['values'][STEP['axes']['x'].index(rpm)]))
        n += 1
        bad += (rb(e, 0x7464), rb(e, 0x7465), rb(e, 0x7466), rb(e, 0x7471)) != (h.n, h.back, h.lean, h.used)
        big += h.n > 0
report('K1', bad == 0 and big > 100, f'0x031A6A: {n} random firings, [7464] [7465] [7466] [7471] equal the model on all but {bad}; hold running on {big}')


def after_cut(img, rpm, plate, recover):
    e = E.Emu(img)
    for _ in range(30):
        fire(e, 4, 1, 1.4, 0.0, rpm)
    top = rb(e, 0x7464)
    for k in range(1, 400):
        fire(e, 0, 0, 1.0 if recover and k >= recover else 1.3, plate, rpm)
        if rb(e, 0x7464) == 0:
            return top, k
    return top, None


ok = True
for rpm in (1000.0, 2000.0, 3000.0, 4000.0, 5000.0):
    r = [[after_cut(R, rpm, p, q) for R in ROMS.values()] for p, q in ((0.0, 0), (5.0, 0), (0.0, 20))]
    ok &= all(len(set(x)) == 1 for x in r) and r[0][0] == (144, 144) and r[2][0][1] <= 21
    sec = lambda k: k * 30 / rpm
    print(f'        {rpm:.0f} rpm: pedal closed {r[0][0][1]} firings = {sec(r[0][0][1]):.2f} s; throttle opened {r[1][0][1]} = {sec(r[1][0][1]):.2f} s; '
          f'front sensor back under 1.05 at firing 20: {r[2][0][1]} = {sec(r[2][0][1]):.2f} s')
report('K2', ok, 'hold after a cut starts at 144 firings, one down per firing; opening the throttle or the sensor recovering shortens it')

e = E.Emu(C)
res = []
for hold, rear, front, ol, dead in ((144, 0.1, 1.2, 0.0, 0), (1, 0.1, 1.0, 0.0, 0), (0, 0.1, 1.2, 0.0, 0), (144, 0.3, 1.2, 0.0, 0), (144, 0.1, 0.99, 0.0, 0),
                                    (144, 0.1, 1.2, 0.05, 0), (144, 0.1, 1.2, 0.0, 1)):
    wb(e, 0x7464, hold)
    wb(e, 0x7BD0, dead)
    for a, v in ((0x43FC, rear), (0x653C, front), (0x798C, ol), (0x7A20, 0.0), (0x65FC, 60.0)):
        wf(e, a, v)
    call(e, 0x3988E)
    res.append(round(b2f(e.read(A(0x7BCC), 4)), 4))
report('R1', res == [0.15, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0], f'0x03988E: [7BCC] = 0.15 while the hold runs with the rear sensor < 0.25 V and front lambda >= 1.0: {res}')

n = nz = 0
for R in ROMS.values():
    e = E.Emu(R)
    for _ in range(250):
        for a, lo, hi in ((0x6624, 0, 12000), (0x62F8, 0, 90), (0x6354, -40, 110), (0x63C4, 0, 300), (0x65FC, 0, 250)):
            wf(e, a, RNG.uniform(lo, hi))
        wb(e, 0x65C2, RNG.choice((0, 1)))
        wb(e, 0x65F6, RNG.choice((0, 0, 1)))
        call(e, 0x33DBE)
        n += 1
        nz += e.read(A(0x77F4), 4) not in (0, 0x80000000)
report('Z1', nz == 0, f'0x033DBE: {n} random calls up to 12,000 rpm, [77F4] never other than 0')

x = bytearray(C)
x[0xCBBDE] = 0
report('N1', after_cut(bytes(x), 2000.0, 0.0, 0) == (0, 1), 'reload value patched to 0 in memory: the hold is 0 at once')
print(f'{CALLS[0]} emulated calls')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
