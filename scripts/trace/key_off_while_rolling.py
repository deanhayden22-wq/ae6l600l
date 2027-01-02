#!/usr/bin/env python3
"""Plan row 1822: the key is switched off and on again while the car rolls in gear, so the wheels keep the engine turning.

Whole program of 20.19c (stock in one case).  Engine speed and road speed are given from outside; the engine does not answer.  The key is bit 1 of byte [4483].
A key that comes back while [8E98] is not 0 posts event 3, which ends in a reset (item 269).
[415C] (engine stopped) is set at a reset and cleared by the first crank pulse taken while the gate [4172] is 0, as the interrupt 0x007110 does (flags_415C_36BE_trace.txt).
The crank decoder itself is not run: finding the crank position again takes up to two turns more.  Kept bytes as on a healthy car: [3474] [366C] [366E] = 1, [2504] = 0.
The start hold [6620] is held at 0, its value with a learned closed stop (item 241, H1); the model's two plate sensors do not fit a learned stop.
  The reset is played here: working memory 0x4000..0xBF9F to 0, kept memory left, start list, tasks."""
import os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import whole_car as W, emu_start_list as SL
from emu_knock_whole_program import volts
LIST = SL.calls(kept=0xFFFF)[0]; SENS = (0x47B66, 0x5A18, 0x5978, 0x5790, 0x5834, 0x6584, 0xC5FC, 0xD64C, 0xD4EC, 0x81C0, 0x8124, 0x56EC, 0xACF4)
OK = []


def flag(c, a, v): c.e.c.flen[a] = 1; c.e.c.fval[a] = v; c.e.put(a, 1, v)
def key(c, on): flag(c, 0x4483, 2 * on)
def see(c): return dict(cut=c.b(0x7D80) & 15, why=c.b(0x7CBC), spark=c.b(0x7E8C), pulse=round(c.f(0x7D94)), timing=round(c.f(0x7E90), 1), want=round(c.f(0x8CE0), 1), plate=round(c.plate, 1), gate=c.b(0x4172), st=c.b(0x8E98), stall=c.b(0x726C), stopped=c.b(0x65F6))


def car(name, rpm, speed):
    st = dict(rpm=rpm, pedal=1.35, map=420., maf=volts(name, 14.), speed=speed)
    c = W.Car(name, st, gear=3, force={a: 90. for a in (0x6354, 0x6350, 0x4144)})
    c.e.free(0x65BD, 0x65A9, 0x8E98, 0x726C, 0x65F6);     [c.e.put(q, 2, v) for q, v in ((0x212C, 0x01FE), (0x3474, 0x01FE), (0x366C, 0x01FE), (0x366E, 0x01FE), (0x3670, 0x00FF), (0x2504, 0x00FF))]
    flag(c, 0x6620, 0); key(c, 1); reset(c); c.drive(9000, pulse); return c


def pulse(c, t=0):
    if c.b(0x415C) and c.rpm > 30 and c.t - c.zero >= 4 and not c.b(0x4172): flag(c, 0x415C, 0)


def reset(c):
    e = c.e; c.zero = c.t; e.c.stub[0x58594 >> 1] = 2; e.c.stubv[0x58594 >> 1] = 0x55555555      # the processor's self-test: passed (it fails in the fast emulator only)
    e.c.flen[0x415C] = 0; e.c.ram[0x4000:0xBFA0] = [0] * 0x7FA0
    for k in range(0xC000):
        n = e.c.flen[k]
        if n: e.put(k, n, e.c.fval[k])
    e.count({**c.good, **c.bad})
    flag(c, 0x415C, 1)
    for f in LIST: e.call(f, 400_000)
    for f in SENS: e.call(f)


def one(k):
    name, rpm, speed, off, ped = k; c = car(name, rpm, speed); a = see(c); L = []; first = {}
    def note(cc, t):
        pulse(cc)
        s = see(cc); x = t - t0
        for n, yes in (('fuel cut', s['cut'] == 15), ('spark off', s['spark'] == 1), ('shutdown', s['st'] == 1)):
            if yes and n not in first: first[n] = x
        if x in (20, 100, 200, 400, 600, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000): L.append((x, s['want'], s['plate']))
    t0 = c.t; n0 = len(c.e.said); key(c, 0); c.drive(off, note); z = see(c); kept = {hex(q): c.b(q) for q in (0x366C, 0x366E, 0x3670, 0x3474, 0x212C, 0x2504)}
    restart = z['st'] != 0; key(c, 1)
    if restart: reset(c)
    if ped: c.state(dict(rpm=rpm, pedal=ped, map=400., maf=volts(name, 20.), speed=speed))
    t1 = c.t; back = {}; M = []
    def note2(cc, t):
        pulse(cc)
        s = see(cc); x = t - t1
        for n, yes in (('injectors on', s['cut'] == 0 and s['why'] == 0 and s['pulse'] > 0 and s['stopped'] == 0), ('spark on', s['spark'] == 0 and s['stopped'] == 0), ('not stalled', s['stall'] == 0)):
            if yes and n not in back: back[n] = x
            if not yes and n in back: back[n + ' lost at'] = x; del back[n]
        if x in (20, 100, 200, 220, 250, 300, 400, 500, 700, 1000, 2000, 5000): M.append((x, s))
    c.drive(6000, note2)
    return k, a, first, L, z, kept, restart, back, M, sorted({x[1] for x in c.e.said[n0:]}), dict(c.e.bad)


if __name__ == '__main__':
    K = [('20.19c', 2000., 50., o, 0) for o in (60, 150, 250, 1000, 5000, 9000)] + [('20.19c', 2000., 50., 1000, 2.), ('stock', 2000., 50., 1000, 0), ('20.19c', 3000., 100., 1000, 0)]
    with get_context('fork').Pool(6) as p: R = {r[0]: r[1:] for r in p.imap(one, K, 1)}
    for k in K:
        a, first, L, z, kept, rs, back, M, said, bad = R[k]
        print('##', *k, '| running', a); print('   after key off, ms:', first, '| (ms, plate asked, plate)', *L); print('   at key on', z, 'RESTART' if rs else 'goes on', kept); print('   after key on, ms:', back); [print('     ', *m) for m in M]; print('   codes', said, bad or '')

    def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t)
    sh, lo = [k for k in K if k[3] < 190], [k for k in K if k[3] > 230]
    say('K1', all(20 <= r[1]['fuel cut'] <= 32 for r in R.values()) and all(520 <= R[k][1]['spark off'] <= 550 for k in lo if k[3] > 600), 'fuel stops %d ms after key off, spark after %d ms' % (R[lo[1]][1]['fuel cut'], R[lo[1]][1]['spark off']))
    say('K2', all(not R[k][5] and R[k][6]['injectors on'] < 40 for k in sh) and all(R[k][5] and 185 <= R[k][1]['shutdown'] <= 225 for k in lo), 'key back within 0.19 s: goes on, fuel %s ms later; the shutdown starts at %d ms, later than that is a restart' % ([R[k][6]['injectors on'] for k in sh], R[lo[0]][1]['shutdown']))
    say('K3', all(195 <= R[k][6]['injectors on'] <= 215 for k in lo), 'restart: fuel and spark allowed again after %s ms of running program' % sorted({R[k][6]['injectors on'] for k in lo}))
    q = {k: [round(m[1]['pulse'] / R[k][0]['pulse'], 2) for m in R[k][7] if m[0] in (1000, 5000)] for k in lo if not k[4]}
    say('K4', all(1.05 < a < 1.2 and 1.25 < b < 1.45 for a, b in q.values()), 'pulse 1 and 5 s after the restart against before, pedal unchanged: %s' % sorted(set(map(tuple, q.values()))))
    say('K5', all(abs(m[1]['plate'] - R[k][0]['plate']) < .6 and abs(m[1]['timing'] - R[k][0]['timing']) < 1. for k in lo if not k[4] for m in R[k][7] if m[0] == 1000), 'plate and timing are back where they were after 1 s (timing within 1 degree, stock the slowest)')
    say('K6', all(not R[k][8] for k in lo) and not any(r[9] for r in R.values()), 'no code from the restart; every function ran')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
