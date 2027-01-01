#!/usr/bin/env python3
"""Row 227: defined tables whose edit does nothing in 20.19c, each with the switch that keeps it off (as the car has it, then flipped)."""
import random, struct, sys, zlib
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, C, mk
import emu_requested_torque as T, defs
OK = []
RNG = {0x6624: (0, 7500), 0x679C: (0, 7500), 0x63F8: (0, 3.5), 0x6350: (-30, 115), 0x6354: (-30, 115), 0x6364: (-30, 70), 0x65FC: (.1, 260), 0x6898: (550, 780),
       0x620C: (150, 2000), 0x62DC: (0, 90), 0x62E4: (0, 20), 0x64D8: (0, 100), 0x63C4: (0, 430), 0x3234: (0, 1), 0x7348: (300, 20000), 0x734C: (300, 20000), 0x85C4: (450, 550), 0x6634: (-300, 300)}
CAR = {0x65C5: 1, 0x844F: 0, 0x984D: 0, 0x5DB5: 1, 0x90C1: 0, 0x65C1: 0, 0x61F4: 0, 0x8EDC: 0, 0x65F1: 0}
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def run(rom, f, seed, fix, args):
    """one call from a random but repeatable RAM state; returns (ROM addresses read, RAM written outside the stack)"""
    e = mk(rom); br, bw = e.read, e.write; done, hits, out = set(), set(), {}
    def w(a, n, v):
        a &= 0xFFFFFFFF; done.update(range(a, a + n))
        if a < 0xFFFFC000 and not 0xFFFFBF00 <= a: out[a & 0xFFFF] = (n, v)
        if a < 0xFFFFC000: bw(a, n, v)
    def r(a, n):
        a &= 0xFFFFFFFF; k = a & 0xFFFF
        if a >= 0xFFFFC000: return 0
        if 0xFFFF2000 <= a < 0xFFFFBF00 and a not in done:
            q = random.Random(seed * 65536 + k)
            if n == 1: v = fix.get(k, q.choice((0, 0, 0, 1, 1, 1, 2, 3, 4, 5)))
            elif n == 2: v = fix.get(k, q.choice((0, q.randint(0, 60), q.randint(0, 2000))))
            elif isinstance(fix.get(k), tuple): v = fix[k][0]
            else: v = T.f2b(fix[k] if k in fix else q.uniform(*RNG.get(k, q.choice(((0, 1), (-1, 1), (0, 100), (0, 5000))))))
            done.update(range(a, a + n)); bw(a, n, v)
        if a < 0x100000: hits.add(a)
        return br(a, n)
    e.read, e.write = r, w
    e.call(f, regs=args or {4: 0, 5: 0}, fregs={4: random.Random(seed).uniform(0, 7000), 5: random.Random(seed + 1).uniform(0, 3)}, max_steps=15000)
    return hits, out
D = defs.load(); TAB = {t.address: t for t in D.tables if t.address is not None}
HIDDEN = {0xD2B14: (1, 4, True), 0xD39A8: (8, 1, False)}     # taken out of the definition file 2027-01-01
def span(a):
    if a in HIDDEN:
        return HIDDEN[a]
    t = TAB[a]; n = 1
    for x in (t.shape or (1,)): n *= x
    st = t.scaling.storagetype if t.scaling else 'float'
    return n, {'float': 4, 'uint16': 2, 'int16': 2}.get(st, 1), st == 'float'
def pert(rom, a, to=None):
    n, z, fl = span(a); r = bytearray(rom)
    for i in range(n):
        p = a + i * z
        if fl: r[p:p+4] = struct.pack('>f', to if to is not None else struct.unpack('>f', r[p:p+4])[0] * .5 + 1.7)
        else: r[p:p+z] = ((int.from_bytes(r[p:p+z], 'big') // 2 + 9)).to_bytes(z, 'big')
    return bytes(r)
def rset(rom, **kv):
    r = bytearray(rom)
    for a, b in kv.items(): p = int(a[1:], 16); r[p:p+len(b)] = b
    return bytes(r)
N = 120
def reads(rom, f, tabs, fix, args=None):
    H = [run(rom, f, s, {**CAR, **fix}, args)[0] for s in range(N)]
    return {a: sum(any(a <= h < a + span(a)[0] * span(a)[1] for h in x) for x in H) for a in tabs}
def differs(rom, f, a, fix, cells, args=None, to=None):
    P = pert(rom, a, to); return sum(any(run(rom, f, s, {**CAR, **fix}, args)[1].get(c) != run(P, f, s, {**CAR, **fix}, args)[1].get(c) for c in cells) for s in range(N // 2))
h = lambda d: ' '.join('%06X:%d' % kv for kv in d.items())
def never(n, what, f, tabs, flip=None, from_=None, fix=None, args=None):
    a = reads(C, f, tabs, fix or {}, args); b = reads(from_ or C, f, tabs, {**(fix or {}), **(flip or {})}, args)
    report(n, not any(a.values()) and all(b.values()), f'{what}: reads as the car is {h(a)} | switch flipped {h(b)} (of {N} states)')
LP = (struct.unpack('>f', C[0xD2A0C:0xD2A10])[0] + struct.unpack('>f', C[0xD2D20:0xD2D24])[0]) / 2
if __name__ == '__main__':
    never('A1', 'Tip-in A set, switch [844F] = 0', 0x3A9B8, (0xCED50, 0xCEDE0), {0x844F: 1})
    never('A2', 'Tip-in disable limits A, switch [844F]', 0x3A684, (0xCD165, 0xCEE60), {0x844F: 1})
    never('A3', 'OL maps B low, B high, Failsafe, switch byte 0x0D299B = 0', 0x3606C, (0xD0244, 0xD0404, 0xD05C4), from_=rset(C, x0D299B=b'\1'))
    never('A4', 'CL target B, switch [984D] = 0', 0x33CC0, (0xD1740,), {0x984D: 1}, args={4: A(0x4100), 5: 0}, fix={0x4100: (A(0x4200),)})
    never('A5', 'Cranking D E F, switch [90C1] = 0', 0x2FC5C, (0xCD346, 0xCD366, 0xCD386), {0x90C1: 1})
    never('A6', 'Idle Speed Stability A, switch [65C5] = 1', 0x51D70, (0xD7EE8,), {0x65C5: 0}, fix={0x8912: int.from_bytes(C[0xD6218:0xD621A], 'big'), 0x8910: 1})
    never('A7', 'Idle Speed Target B, limit 0x0D64CC on the coolant [6354]', 0x50E0C, (0xD6F74,), from_=rset(C, x0D64CC=struct.pack('>f', 20.)), fix={0x6354: 90., 0x67EC: 10})
    never('A8', 'Timing Blend RPM Limit, switch [65C5]', 0x4004A, (0xD2B14,), {0x65C5: 0})
    never('A10', 'Min Primary Base Enrichment 1 (Non-Primary OL), test connector [65C1] = 0', 0x2F550, (0xCC830,), {0x65C1: 1})
    never('A11', 'Speed Limiting (Throttle) Intelligent, switch [5DB5] = 1', 0xBB9EA, (0xF8954,), {0x5DB5: 3}, args={4: 0}, fix={0x6624: 6000., 0x9704: 0, 0x971C: 0, 0x5FB8: 0})
    never('A12', 'Low Pulse Width compensation, window 10000..10000', 0x4346E, (0xD39A8,), from_=rset(C, x0D2D28=struct.pack('>f', 0.), x0D2D24=struct.pack('>f', 9.)), fix={0x62F8: LP, 0x65FC: 0.5, 0x5BE3: 0, 0x80ED: 1, 0x6350: 90.})
    LATE = rset(C, x0CBC62=(750).to_bytes(2, 'big'))
    calm = {0x6624: 2000., 0x62DC: 10., 0x6350: 80., 0x65FC: 40., 0x6898: 740., 0x63F8: .5, 0x79A4: 500., 0x79A8: 0., 0x6810: 3, **{k: 0 for k in range(0x79FC, 0x7A08)}}
    neutral, high = {**calm, 0x6810: 0}, {**calm, 0x63F8: 2.}
    R = {}
    for a, fx, to in ((0xCC17C, calm, 200.), (0xCC180, calm, 100.), (0xCC1A8, neutral, 100.), (0xCC1F4, calm, 1.), (0xCC204, {**calm, 0x79EE: 5000}, .1), (0xCC1D8, calm, 1.), (0xCBC5A, {**high, 0x79EE: 150}, None)):
        R[a] = tuple(differs(m, 0x3643A, a, fx, (0x79C4,), None, to) for m in (C, LATE))
    report('B1', all(v[0] == 0 and v[1] for v in R.values()), f'CL delay limits, delay word [79C4]: changed states with the tune\'s delay 0 / with the stock 750: {({"%06X" % k: v for k, v in R.items()})}')
    G = (0x7998, 0x799C, 0x7994, 0x798C); z = sum(run(C, 0x3606C, s, {**CAR, 0x79C4: 0, 0x79C2: 0}, None)[1].get(0x798C) != run(C, 0x3606C, s, {**CAR, 0x79C4: 0, 0x79C2: 900}, None)[1].get(0x798C) for s in range(N))
    y = sum(run(C, 0x3606C, s, {**CAR, 0x79C4: 750, 0x79C2: 0}, None)[1].get(0x798C) != run(C, 0x3606C, s, {**CAR, 0x79C4: 750, 0x79C2: 900}, None)[1].get(0x798C) for s in range(N))
    report('B2', z == 0 and y, f'open loop enrichment [798C] against the transition counter [79C2]: {z} states differ with delay 0, {y} with 750 (so the transition tables 0CCD78 0CC178 0CE5F8 0CC174 0CE640 only count)')
    S = {a: (differs(C, 0xBCEA4, a, {}, (0x85B8,), {4: 0}), differs(C, 0xBCEA4, a, {0x5DB5: v}, (0x85B8,), {4: 0})) for a, v in ((0xF9C60, 2), (0xF98A0, 2), (0xF9EE0, 3))}
    live = {a: differs(C, 0xBCEA4, a, {}, (0x85B8,), {4: 0}) for a in (0xF99E0, 0xF9788)}
    report('B3', all(v[0] == 0 and v[1] for v in S.values()) and all(live.values()), f'requested torque [85B8]: Sport Sharp, Limit B, Intelligent (car, selector flipped) {({"%06X" % k: v for k, v in S.items()})}; Sport and Limit A {({"%06X" % k: v for k, v in live.items()})}')
    ONE = rset(C, x0D2D48=struct.pack('>f', 1.)); gf = {0x80F8: 1, 0x80F9: 1, 0x65C0: 0, 0x971C: 0, 0x9704: 0, 0x63F8: 1.5}
    P = {a: (differs(C, 0x4359C, a, {**gf, 0x6812: g}, (0x80F0,)), differs(ONE, 0x4359C, a, {**gf, 0x6812: g}, (0x80F0,))) for g, a in enumerate((0xD5394, 0xD53C4, 0xD53F4, 0xD5424, 0xD5454), 1)}
    report('B4', all(v[0] == 0 and v[1] for v in P.values()), f'per-gear timing [80F0], multiplier 0x0D2D48 = 0.0 / 1.0: {({"%06X" % k: v for k, v in P.items()})}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
