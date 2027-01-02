#!/usr/bin/env python3
"""Row 906: how the cold start codes P050A (idle speed) and P050E (exhaust warm-up) count, and how far the car is from them (item 1107)."""
import os, sys
from multiprocessing import Pool
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_editor_limits as M, log_replay as P                    # noqa: E402
from emu_torque_self_tests import A, C, mk                       # noqa: E402
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'log_extracts')
f = lambda e, a: __import__('struct').unpack('>f', e.read(A(a), 4).to_bytes(4, 'big'))[0]


def sf(e, a, v): e.write(A(a), 4, int.from_bytes(__import__('struct').pack('>f', v), 'big'))


def idle(ect, under, seen, n=400):
    """P050A counter alone: rpm `under` below the target; seen = cold start retard has been there.  -> (pass of the verdict, 'fails'/'passes')"""
    e = mk(C); e.write(A(0x6BE6), 1, 1); e.write(A(0x8970), 1, 1); sf(e, 0x895C, 1300.); sf(e, 0x6624, 1300. - under); sf(e, 0x6350, ect); sf(e, 0x7FBC, 10. if seen else 0.)
    for i in range(1, n):
        e.steps = 0; e.call(0x2B940)
        if e.read(A(0x6BEA), 1): return i, 'fails' if e.read(A(0x6BEB), 1) else 'passes', f(e, 0x6BD0), f(e, 0x6BD8)
    return None


def warm(ect, mapp, shown, pump=0, asked=10.):
    """P050E inputs and counter from the end of cranking, 32 ms a pass.  shown = degrees the real timing is below its base map."""
    e = mk(C); e.write(A(0x6BE7), 1, 1); e.write(A(0x8E46), 1, pump); sf(e, 0x6354, ect); sf(e, 0x6898, 750.); sf(e, 0x61FC, mapp); sf(e, 0x7FBC, asked); sf(e, 0x7F0C, 20.); sf(e, 0x895C, 1300.); sf(e, 0x6624, 1300.)
    for i in range(4): sf(e, 0x7E90 + 4 * i, 20. - shown)
    for i in range(1, 700):
        e.write(A(0x67EC), 2, 4 * i); e.steps = 0; e.call(0x2B68E); e.steps = 0; e.call(0x2B7C0)
        if e.read(A(0x6BE8), 1): return round(i * .032, 1), 'fails' if e.read(A(0x6BE9), 1) else 'passes', round(f(e, 0x6BC4), 1), round(f(e, 0x6BCC), 1)
    return 'never judged'


def drive(s, n=520):
    rows = P.load(f'{D}/start_20.19e_{s}.csv')[:n]; R = P.ColdStart('20.19e', rows[0], force={0x8910: 1}); k = 0xADAC + M.ROMS['20.19e'][0x9A834 + 2542]; last = rows[0]['time']; o = []
    for r in rows:
        dt = r['time'] - last; last = r['time']; R.step(r, ms=max(10, round((dt if 0 < dt < 1 else .04) * 100) * 10)); e = R.e; e.set({k: e.b(k) | 4})       # the key-on list of codes still to test
        o.append((r['time'] - rows[0]['time'], e.f(0x6624), e.f(0x895C), *(e.b(a) for a in (0x6BE6, 0x6BE7, 0x6BEA, 0x6BEB, 0x6BE8, 0x6BE9)), e.f(0x6BC4), e.f(0x6BCC), e.f(0x6BD0), e.f(0x6BD8), e.f(0x7FBC), e.f(0x61FC), e.f(0x6BBC), e.f(0x6354)))
    return s, o, dict(R.e.bad)


def job(a): return {'i': idle, 'w': warm, 'd': drive}[a[0]](*a[1:])


if __name__ == '__main__':
    bad = 0

    def report(n, ok, t):
        global bad; bad += not ok; print(n, 'PASS' if ok else 'FAIL', t, flush=True)
    I = [('i', t, u, s) for t in (0., 15., 25., 50.) for u, s in ((99, 0), (101, 0), (149, 1), (151, 1), (224, 1), (226, 1), (299, 1), (301, 1))]
    W = [('w', t, m, s, p) for t in (10., 35.) for m in (200., 250., 300.) for s in (0, 3, 6) for p in (0, 1)] + [('w', 20., 250., 0, 0, 4.9)]
    J = [('d', s) for s in ('2C', '15C', '35C')] + I + W
    with Pool(8) as p: R = dict(zip(J, p.map(job, J, chunksize=1)))
    lim = {t: next((u for u in (151, 226, 301) if R[('i', t, u, 1)][1] == 'fails'), None) for t in (0., 15., 25., 50.)}
    report('I1', all(R[j][0] == 157 for j in I), 'P050A: the verdict comes after 157 passes of 32 ms in a row (5.0 s) on one side')
    report('I2', lim == {0.: 151, 15.: 226, 25.: 301, 50.: 301}, f'P050A: smallest step under the idle target that fails once the cold start retard has been there, by coolant C: {lim}')
    report('I3', all(R[('i', t, 101, 0)][1] == 'fails' and R[('i', t, 99, 0)][1] == 'passes' for t in lim), 'P050A: with no retard at all so far, more than 100 rpm under the target fails')
    report('I4', all((R[('i', t, u, 1)][2] > 5000) == (R[('i', t, u, 1)][1] == 'passes') and (R[('i', t, u, 1)][3] > 5000) == (R[('i', t, u, 1)][1] == 'fails') for t in lim for u in (149, 301)), 'P050A: [6BD0] counts the good passes, [6BD8] the bad ones (item 1112)')
    print('   P050E index / limit at 14.0 s after the starter, rows: coolant, manifold mmHg, degrees of retard the engine really shows')
    for t in (10., 35.):
        for m in (200., 250., 300.): print(f'   {t:4.0f} C {m:4.0f} mmHg  ' + '   '.join(f"{s} deg: {R[('w', t, m, s, 0)][2]:5.1f} / {R[('w', t, m, s, 0)][3]:4.1f} {R[('w', t, m, s, 0)][1]}" for s in (0, 3, 6)))
    report('W1', all(R[('w', t, m, s, 0)][1] == R[('w', t, m, s, 1)][1] for t in (10., 35.) for m in (200., 250., 300.) for s in (0, 3, 6)), 'P050E: the secondary air pump adds 150 to both sides and changes no verdict')
    report('W2', R[('w', 20., 250., 0, 0, 4.9)] == 'never judged', 'P050E: with the asked retard under 5 degrees it is never judged')
    for s in ('2C', '15C', '35C'):
        _, o, b = R[('d', s)]; E_ = [x for x in o if x[3]]; w = next((x for x in o if x[7]), None)
        report('D ' + s, not b and not any(x[6] or x[8] for x in o) and any(x[5] for x in o), f'logged start: P050A passes at {next(x[0] for x in o if x[5]):.1f} s, rpm at most {max(x[2] - x[1] for x in E_):.0f} under the target while watched; '
               + (f'P050E passes at {w[0]:.1f} s with {w[9]:.0f} against {w[10]:.0f}, manifold {w[14]:.0f} mmHg' if w else 'P050E not watched (intake air more than 5 C from coolant)'))
    same = len({(b[0xC4A56:0xC4A72], b[0xC561C:0xC5654], b[0xAB674:0xAB69C]) for b in M.ROMS.values()}) == 1; report('B', same, f'the numbers of both checks are the same in {len(M.ROMS)} files: {", ".join(M.ROMS)}')
    print('ALL PASS' if not bad else 'FAILED', bad); sys.exit(bool(bad))
