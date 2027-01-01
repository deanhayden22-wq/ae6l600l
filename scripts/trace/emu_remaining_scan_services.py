#!/usr/bin/env python3
"""Row 193: the remaining services 08, AA, B6, B7, 28: can a scan tool start a test or move a part?"""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import multiprocessing as mp
import emu_requested_torque as T
import emu_tank_leak_codes as K
from emu_scan_tool_test_results import rows
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def new(R=C, volts=12.5, temp=25., seconds=0, stopped=1, key=1, step=0, session=1, alone=0):
    e = mk(R)
    for a in range(0x2000, 0xBF00, 4): e.write(A(a), 4, 0)
    for a, v in ((0x4130, volts), (0xACC0, temp)): e.write(A(a), 4, T.f2b(v))
    for a, v in ((0x65BD, key), (0x65F6, stopped), (0x34D8, step), (0xB018, session), (0xB01A, alone)): e.write(A(a), 1, v)
    e.write(A(0xACC4), 2, seconds)
    return e
def ask(e, h, *ids):
    out, how = [], []
    e.stub(0x98828, r0=0)
    e.stub(0x9D052, fn=lambda m: [m.write(m.R[5] + i, 1, ids[i] if i < len(ids) else 0) for i in range(m.R[6] & 0xFFFF)])
    e.stub(0x9CFEE, fn=lambda m: out.extend(m.read(m.R[5] + i, 1) for i in range(m.R[6] & 0xFFFF)))
    for x in (0x98832, 0x9CABE): e.stub(x, fn=lambda m: how.append('yes'))
    e.stub(0x9884E, fn=lambda m: how.append(f'no {m.R[5] & 0xFF:02X}' if m.R[5] & 0xFF else 'silent')); e.stub(0x98686, fn=lambda m: how.append(f'no {m.R[5] & 0xFF:02X}'))
    e.steps = 0; e.call(h, regs={4: len(ids), 5: 0, 6: len(ids)}, max_steps=10**6)
    return (how or ['nothing'])[0], bytes(out[:-8])
WANT = ('tight tank', 'small leak (tank reaches 14)', 'large leak (tank reaches 4)')
def tank(name):
    """The model tank of item 354, but the test is started by service 08 with the key on."""
    parked = K.parked; box = []
    def key_on(rom=C, **k):
        e = parked(rom, key=1, woken=0, flow=0., load=0., allowed=0); e.write(A(0xACC0), 4, T.f2b(20.)); e.write(A(0x65F6), 1, 1)
        ask(e, 0x99630, 1); e.write(A(0xACC0), 4, T.f2b(20.)); old = e.call
        e.call = lambda x, *a, **k: old(0x9525A if x == 0x95216 else x, *a, **k); box.append(e); return e
    K.parked = key_on
    r = K.test(name, **{n: k for n, k, w in K.SCEN}[name]); e = box[0]
    bad = [f'{q[1]:02X}' for q in rows(ask(e, 0x99130, 0x3C)[1]) for v, lo, hi in [[(q[k] << 8 | q[k + 1]) for k in (3, 5, 7)]]
           if not (lambda f: f(lo) <= f(v) <= f(hi))((lambda x: x - 65536 if q[2] == 0xFE and x > 32767 else x))]
    return name, (r[2], r[3][-1][1], r[1], bad)
if __name__ == '__main__':
    r = {n: [i for i in range(256) if i % 32 and ask(new(R), 0x99630, i)[0] != 'silent'] for n, R in BINS.items()}
    report('T1', set(map(tuple, r.values())) == {(1,)}, f'service 08: numbers that do something {r}')
    e = new(); a = ask(e, 0x99630, 1)[0], e.read(A(0xB004), 1), e.read(A(0xB005), 1)
    report('T2', a == ('yes', 1, 1), f'service 08, test 01, key on, engine stopped, 12.5 V, 25 C -> answer, [B004], [B005] = {a}')
    g = {'10.8 V': dict(volts=10.8), '11.0 V': dict(volts=11.), '4 C': dict(temp=4.), '5 C': dict(temp=5.), '44 C': dict(temp=44.), '46 C': dict(temp=46.), 'engine running': dict(stopped=0), 'key off': dict(key=0),
         'test already 1640 s old': dict(seconds=1640), '1641 s': dict(seconds=1641)}
    g = {k: ask(new(**v), 0x99630, 1)[0] for k, v in g.items()}
    report('T3', [v == 'yes' for v in g.values()] == [0, 1, 0, 1, 1, 0, 0, 0, 1, 0], f'conditions {g}')
    def allowed(asked, **k):
        e = new(**k); e.write(A(0xB005), 1, asked); e.stub(0x5CC9A, r0=0); e.call(0x9155E, max_steps=10**5); return e.read(A(0xACDB), 1)
    w = (allowed(0), allowed(1), allowed(1, stopped=0), allowed(1, temp=60.))
    report('T4', w == (0, 1, 0, 0), f'[ACDB] = leak test on, with the key on: not asked, asked, asked with engine running, asked at 60 C = {w}')
    with mp.get_context('fork').Pool(3) as p: z = dict(p.map(tank, WANT))
    report('T7', all(v[1] == 20 and not v[2] for v in z.values()) and not z['tight tank'][3] and all(v[3] for n, v in z.items() if n != 'tight tank'), f'whole test with the key on, asked for by the scan tool, model tanks -> (seconds, last step, results kept for codes, tests of group 3C outside their limits): {z}')
    q = {f'{s:02X}': {ask(new(), h, i)[0] for i in range(256)} for s, h in ((0xB6, 0x9A5A4), (0xB7, 0x9A5E8))}
    report('T5', all(v <= {'no 13', 'no 22'} for v in q.values()), f'B6 and B7, all 256 numbers: {q}')
    t = {n: ask(new(R), 0x9A500)[1] for n, R in BINS.items()}
    report('T6', len(set(t.values())) == 1 and len(t['stock']) == 105, f'service AA: {len(t["stock"])} fixed bytes, first {t["stock"][:9].hex(" ")}, the same in all bins')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
