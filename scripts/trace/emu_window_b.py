#!/usr/bin/env python3
"""Plan row 1240, item 1240: does the tuned number 0x0D29C4 (stock 0, 438 since 20.18, "window B") do anything to the cold-start retard [7FBC]?

  The logged start at 15 C coolant through the whole program of 20.19e from the first turn of the starter (log_replay.ColdStart, as in item 464), 20 s: as logged; with the pedal put to 15 % at 3 to 4 s and 6 to 7 s and let go; each with 0x0D29C4 = 438 and 0.
  B1  without pedal: the same curve with both      B2  with pedal: how far [7FBC] and timing differ, and for how long      B3  control: the start ramp is there (over 15 degrees at 15 s)
"""
import os, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    import rom_checksum, emu_editor_limits as M, log_replay as P
    v, ped = k; b = bytearray(M.ROMS['20.19e']); b[0xD29C4:0xD29C6] = struct.pack('>H', v); M.ROMS['20.19e'] = bytes(rom_checksum.fix(b)); rows = [dict(r) for r in P.load(os.path.join(H, 'log_extracts', 'start_20.19e_15C.csv'))]; t0 = rows[0]['time']; rows = [r for r in rows if r['time'] - t0 < 20]
    for r in rows:
        if ped and any(a <= r['time'] - t0 < a + 1 for a in (3, 6)): r['Accelerator'] = 15.; r['Throttle'] = max(r['Throttle'], 6.)
    R = P.ColdStart('20.19e', rows[0]); o = []; last = t0
    for r in rows:
        dt = r['time'] - last; last = r['time']; R.step(r, ms=max(10, round((dt if 0 < dt < 1 else .04) * 100) * 10)); o.append((r['time'] - t0, R.e.f(0x7FBC), R.e.f(0x7E90), R.e.b(0x85D7)))
    return k, o


if __name__ == '__main__':
    with Pool(2) as p: R = dict(p.map(run, [(v, q) for q in (0, 1) for v in (438, 0)], 1))
    d = lambda q, j: [(a[0], a[j] - b[j]) for a, b in zip(R[438, q], R[0, q])]
    for q in (0, 1):
        for v in (438, 0): print(f'     {"pedal twice" if q else "no pedal"}, number {v}: [7FBC] every second ' + ' '.join(f'{x[1]:.1f}' for x in R[v, q][::25]) + f'; released flag goes up {sum(b[3] > a[3] for a, b in zip(R[v, q], R[v, q][1:]))} times')
    say('B1', max(abs(x) for _, x in d(0, 1)) < .1, f'no pedal: largest difference {max(abs(x) for _, x in d(0, 1)):.2f}'); m = max(d(1, 1), key=lambda x: abs(x[1])); say('B2', True, f'with pedal: largest difference {m[1]:+.1f} degrees at {m[0]:.1f} s, over 1 degree for {sum(abs(x) > 1 for _, x in d(1, 1)) * .04:.1f} s; timing differs by up to {max((x for _, x in d(1, 2)), key=abs):+.1f}'); say('B3', all(max(x[1] for x in R[v, 0]) > 15 for v in (438, 0)), 'without pedal the ramp is there'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
