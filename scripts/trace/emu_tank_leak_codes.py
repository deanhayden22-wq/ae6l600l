"""Emulate the fuel tank leak test and the codes it leaves (plan row 161, item 354).

T1 the whole parked test, 0x095216 every 64 ms, against a simple model of pump, tank and valves
T2 the report at the next key-on, 0x092F1A: which kept result gives which code
T3 0x094C52: results of the scan-tool version of the test
T4 P2401 / P2402, the electrical check of the pump line, with the key on (0x095E6C, 0x095FD0)
T5 the same with the key off (0x095F42, 0x0960EA): the result is kept, not stored as a code
T6 what must be true before the parked test starts (0x09155E)
"""
import os
import sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import BINS, C, mk

CODE = {146: 'P2401', 161: 'P2402', 160: 'P2404', 153: 'P1451', 30: 'P0456', 155: 'P0455', 157: 'P0441'}
KEPT = {0xFFFF34E0: 'P2404', 0xFFFF34E2: 'P1451', 0xFFFF34E4: 'P0456', 0xFFFF34E6: 'P0455', 0xFFFF34E8: 'pass'}
ATM = 760.0


def f(e, a, v):
    e.write(a, 4, T.f2b(v))


def guard8(v):
    return (v << 8 | (~v & 0xFF)) & 0xFFFF


def codes(e):
    log = []
    e.stub(0x09ED90, fn=lambda m: log.append(('set', CODE.get(m.R[4] & 0xFF, m.R[4] & 0xFF))))
    e.stub(0x09EDEC, fn=lambda m: log.append(('clear', CODE.get(m.R[4] & 0xFF, m.R[4] & 0xFF))))
    return log


def parked(rom=C, **k):
    """A car woken hours after key-off, everything right for the test."""
    d = dict(woken=1, key=0, batt=12.5, coolant=20.0, flow=20000.0, load=0.0, allowed=1)
    d.update(k)
    e = mk(rom)
    e.stub(0x0582AC, r0=0)
    e.stub(0x05CC9A, r0=d['woken'])
    e.stub(0x022F92, r0=1)
    for a in range(0xFFFFAC68, 0xFFFFAD20):
        e.write(a, 1, 0)
    e.write(0xFFFF65BD, 1, d['key'])
    f(e, 0xFFFF4130, d['batt'])
    f(e, 0xFFFF4144, d['coolant'])
    f(e, 0xFFFF3194, d['flow'])
    f(e, 0xFFFF31E0, d['load'])
    e.write(0xFFFF31DC, 1, 0)
    e.write(0xFFFF3694, 1, 5)
    e.write(0xFFFFB005, 1, 0)
    e.write(0xFFFFB004, 1, 0)
    for a, v in ((0xFFFF34D8, 0), (0xFFFF34DA, d['allowed']), (0xFFFF34DC, 0), (0xFFFF34DE, 1)):
        e.write(a, 2, guard8(v))
    f(e, 0xFFFF7E68, ATM)
    e.call(0x091368, max_steps=10**9)
    f(e, 0xFFFF4144, d['coolant'])
    return e


def test(name, orifice=-18.0, tank=-26.0, tau=60.0, pump=True, valve=True, purge=True, rom=C):
    """Run the parked test. orifice / tank: pressure (mmHg) the pump reaches against its own hole / the tank."""
    e = parked(rom)
    p, tk, t, steps, last, since, jumped, goal = ATM, 0.0, 0.0, [], -1, 0.0, False, 0.0
    while t < 2400:
        e.call(0x095216, max_steps=10**9)
        t += 0.064
        st = e.read(0xFFFF34D8, 1)
        since += 0.064
        if st == last and since > 45 and not jumped and abs(p - ATM - (orifice if st == 4 else tank)) < 0.1 and st in (4, 9):
            n = 4300 if st == 4 else 13900       # steady: skip the waiting, only the pass counter moves
            for a in (0xFFFFACC6, 0xFFFFACF8):
                e.write(a, 2, n)
            t, jumped = t + max(0.0, n * 0.064 - since), True
        if st != last:
            steps.append((round(t), st))
            last, since, jumped = st, 0.0, False
        v, m, g = (e.read(0xFFFFACDD + i, 1) for i in range(3))
        on = m and pump
        if v and valve:                          # the pump and the gauge now see the tank
            tk += ((0.0 if g and purge else tank if on else 0.0) - tk) * 0.064 / (3.0 if g and purge else tau)
            goal, tc = tk, 0.5
        else:                                    # the pump pulls against its own small hole
            tk += -tk * 0.064 / 600.0
            goal, tc = (orifice if on else 0.0), 2.0
        p += (ATM + goal - p) * min(1.0, 0.064 / tc)
        f(e, 0xFFFF7E68, p)
        if st == 20:
            break
    res = [n for a, n in KEPT.items() if e.read(a, 1) == 1]
    flags = [i for i in range(10) if e.read(0xFFFFACD0 + i, 1) == 1]
    return name, res, round(t), steps, flags


SCEN = [('tight tank', {}, 'pass'),
        ('pump does not run', dict(pump=False), 'P2404'),
        ('pump hole blocked (55 mmHg)', dict(orifice=-55.0), 'P2404'),
        ('pump barely pulls (3 mmHg)', dict(orifice=-3.0, tank=-3.0), 'P2404'),
        ('changeover valve never moves', dict(valve=False), 'P2404'),
        ('purge valve does not open', dict(purge=False), 'pass'),
        ('small leak (tank reaches 14)', dict(tank=-14.0), 'P0456'),
        ('large leak (tank reaches 4)', dict(tank=-4.0, tau=10.0), 'P0455'),
        ('hose to the tank blocked', dict(tank=-45.0, tau=1.0), 'P1451')]


def run(i):
    n, k, want = SCEN[i]
    return test(n, **k) + (want,)


def report(kept):
    out = {}
    for a, n in KEPT.items():
        e = parked()
        log = codes(e)
        e.stub(0x02F8EA, r0=0)
        for x in ('0x058318', '0x058458', '0x05836C', '0x058404', '0x0582E0'):
            e.stub(int(x, 16), r0=0)
        for b in KEPT:
            e.write(b, 2, guard8(1 if a == b else 0))
        for b in range(0xFFFF3480, 0xFFFF34D8, 4):
            e.write(b, 2, 0)
            e.write(b + 2, 2, 0xFFFF)
        f(e, 0xFFFF637C, 40.0)
        e.write(0xFFFF67EC, 2, 5000)
        e.write(0xFFFFB005, 1, 0)
        for _ in range(3):
            e.call(0x092F1A, max_steps=10**9)
        out[n] = (log, e.read(a, 1))
    return out


def line(fn, cmd, status, n):
    e = mk(C)
    log = codes(e)
    for g in (0x0584C8, 0x0584FA):
        e.stub(g, r0=1)
    for a in range(0xFFFFAD18, 0xFFFFAD28):
        e.write(a, 1, 0)
    for a in (0xFFFF35CC, 0xFFFF35CE, 0xFFFF35D0, 0xFFFF35D2):
        e.write(a, 2, guard8(0))
    for x in ('0x058318', '0x058458', '0x05836C', '0x058404', '0x0582E0'):
        e.stub(int(x, 16), r0=0)
    e.mmio(0xFFFFF75E, 2 if cmd else 0)
    e.write(0xFFFF97F6, 1, status)
    for i in range(n):
        e.call(fn, max_steps=10**9)
        kept = [e.read(a, 1) for a in (0xFFFF35CC, 0xFFFF35CE, 0xFFFF35D0, 0xFFFF35D2)]
        if log or any(kept):
            return i + 1, log[:1], kept
    return None, [], kept


def check(n, ok, text):
    print(n, 'PASS' if ok else 'FAIL', text)
    return ok


if __name__ == '__main__':
    good = []
    with ProcessPoolExecutor(6) as ex:
        res = list(ex.map(run, range(len(SCEN))))
    for name, got, secs, steps, flags, want in res:
        print('   %-34s %-8s after %5d s, last steps %s, flags %s' % (name, got, secs, [x for _, x in steps][-6:-3], flags))
    good.append(check('T1', all(r[1] == [r[5]] for r in res), 'nine model cars give the expected result'))
    r = report(KEPT)
    print('  ', r)
    good.append(check('T2', all(r[n][0][:1] == [('set', n)] and len(r[n][0]) == 1 for n in list(KEPT.values())[:4])
                      and len(r['pass'][0]) == 4 and all(k == 'clear' for k, _ in r['pass'][0])
                      and all(v[1] == 0 for v in r.values()), 'one kept result, one code; a pass clears all four; then forgotten'))
    m = []
    for i in (0, 4, 7, 11, 12):
        e = mk(C)
        log = codes(e)
        for a in range(0xFFFFACE8, 0xFFFFACF8):
            e.write(a, 1, 0)
        e.write(0xFFFFACE8 + i, 1, 1)
        e.call(0x094C52)
        m.append(log)
    print('  ', m)
    good.append(check('T3', [x[0] for x in m[:4]] == [('set', 'P2404'), ('set', 'P0441'), ('set', 'P0455'), ('set', 'P0455')]
                      and len(m[4]) == 3, 'scan-tool test results'))
    w = [line(0x095E6C, 0, s, 60) for s in (0, 1, 2, 3)] + [line(0x095FD0, 1, s, 60) for s in (0, 1, 2, 3)]
    print('  ', w)
    good.append(check('T4', w[0][1] == [('clear', 'P2401')] and w[2][1] == w[3][1] == [('set', 'P2401')]
                      and w[5][1] == [('set', 'P2402')] and w[4][1] == [('clear', 'P2402')], 'pump line electrical codes, key on'))
    w = [line(0x095F42, 0, s, 60) for s in (0, 2)] + [line(0x0960EA, 1, s, 60) for s in (0, 1)]
    print('  ', w)
    good.append(check('T5', all(x[0] and not x[1] and sum(x[2]) == 1 for x in w), 'key off: a kept result, no code yet'))
    s = {}
    for n, k in (('all right', {}), ('not woken by the timer', dict(woken=0)), ('key on', dict(key=1)), ('battery 10.5 V', dict(batt=10.5)),
                 ('coolant 2 C', dict(coolant=2.0)), ('coolant 46 C', dict(coolant=46.0)), ('vapour flow sum 2000', dict(flow=2000.0)),
                 ('vapour load 0.3', dict(load=0.3)), ('key-off check failed', dict(allowed=0))):
        e = parked(**k)
        e.call(0x09152C)
        e.call(0x09155E)
        s[n] = e.read(0xFFFFACDB, 1)
    print('  ', s)
    good.append(check('T6', s.pop('all right') == 1 and not any(s.values()), 'conditions to start'))
    same = all(BINS[b][0x0C47B0:0x0C47D0] == C[0x0C47B0:0x0C47D0] and BINS[b][0x0C4A90:0x0C4AF8] == C[0x0C4A90:0x0C4AF8]
               and BINS[b][0x0C56B4:0x0C5768] == C[0x0C56B4:0x0C5768] and BINS[b][0x091368:0x0961A0] == C[0x091368:0x0961A0] for b in BINS)
    good.append(check('T7', same, 'code and settings equal in stock, 20.19c and 20.19e'))
    print('ALL PASS %d' % len(good) if all(good) else 'FAIL')
    sys.exit(not all(good))
