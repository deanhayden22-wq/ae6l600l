#!/usr/bin/env python3
"""Plan row 1244, item 1244: do the car's own logs show that the tuned number 0x0D29C4 = 438 works after a cold start (item 1240)?

  Every logged cold start (coolant under 150 F, the starter seen in the log) in which the pedal was pressed and let go within 40 s and then stayed up for 6 s.  The first seconds are run through the whole program of that tune from the first turn of the starter (log_replay.ColdStart) with the number at 438 and at 0, with every logged pedal, rpm and airflow.
  C1  where the two runs differ by over 1 degree: the logged timing (knock terms taken off) lies nearer to the run with 438      C2  control: over the rows where they do not differ both are as near      Logs are only read.
"""
import csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
OK = []; ROM = ('20.18', '20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def find(f):
    R = []; n = os.path.basename(os.path.dirname(f)).split()[-1]
    if n not in ROM: return None
    for q in csv.DictReader(open(f, errors='replace')):
        try: r = {k: float(v) for k, v in q.items() if k in ('time', 'RPM', 'MAF', 'Accelerator', 'Throttle', 'Timing', 'ECT', 'IAT', 'MPH', 'FFB', 'ATM(psi)', 'MAP', 'AFC', 'AFL', 'FBKC', 'FLKC', 'RQTQ', 'Trgt_Boost', 'wgdc', 'IPW')}
        except Exception: continue
        r['mrp'] = r['MAP'] - r['ATM(psi)']; r['load'] = r['MAF'] * 60 / max(r['RPM'], 1); R.append(r)
        if R[-1]['time'] - R[0]['time'] > 90: break
    s = next((i for i, x in enumerate(R[:750]) if x['RPM'] < 400 and any(y['RPM'] > 700 for y in R[i:i + 60])), None) if len(R) > 400 else None
    if s is None: return None
    i0 = next(i for i in range(s, len(R)) if R[i]['RPM'] > 700)
    if R[i0 + 25]['ECT'] > 150: return None
    for r in R[:i0 + 25]: r['ECT'] = R[i0 + 25]['ECT'] if abs(r['ECT'] - R[i0 + 25]['ECT']) > 15 else r['ECT']
    for i in range(len(R) - 151, i0, -1):
        if R[i]['Accelerator'] < .3 <= R[i - 1]['Accelerator'] and 1 < R[i]['time'] - R[i0]['time'] < 40 and max(x['Accelerator'] for x in R[i:i + 150]) < .3: return n, os.path.basename(os.path.dirname(f)).split()[0] + ' ' + os.path.basename(f), R[s:i + 200], round(R[i0 + 25]['ECT']), R[i0]['time']
    return None


def run(k):
    import rom_checksum, emu_editor_limits as M, log_replay as P
    (n, f, rows, ect, t0), v = k; b = bytearray(M.ROMS[n]); b[0xD29C4:0xD29C6] = struct.pack('>H', v); M.ROMS[n] = bytes(rom_checksum.fix(b)); R = P.ColdStart(n, rows[0]); o = []; last = rows[0]['time']
    for r in rows:
        dt = r['time'] - last; last = r['time']; R.e.set({0x65C0: int(r['MPH'] < 2), 0x65D0: int(r['MPH'] < 2)}); q = R.step(r, ms=max(10, round((dt if 0 < dt < 1 else .04) * 100) * 10)); o.append((r['time'] - t0, r['Timing'] - r['FBKC'] - r['FLKC'], q['Timing'], R.e.f(0x7FBC)))
    return n, f, v, o


if __name__ == '__main__':
    with Pool(3) as p:
        C = [c for c in p.map(find, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*/log[0-9]*.csv'))) if '_stale' not in f], 4) if c]; D = {}
        for n, f, v, o in p.imap_unordered(run, [(c, v) for c in C for v in (438, 0)], 1): D[n, f, v] = o
    far = []; same = []
    for c in C:
        a, b = D[c[0], c[1], 438], D[c[0], c[1], 0]; x = [(abs(p[1] - p[2]), abs(q[1] - q[2])) for p, q in zip(a, b) if p[0] > 2 and abs(p[2] - q[2]) > 1]; y = [(abs(p[1] - p[2]), abs(q[1] - q[2])) for p, q in zip(a, b) if p[0] > 2 and abs(p[2] - q[2]) <= 1]; far += x; same += y
        print(f'     {c[0]} {c[1]}, coolant {c[3]} F: they differ for {len(x) * .04:.1f} s' + (f'; logged timing is off by {st.median(u for u, _ in x):.1f} (438) and {st.median(w for _, w in x):.1f} (0) in the middle' if x else '') + f'; elsewhere off by {st.median(u for u, _ in y):.1f}', flush=True)
    m = lambda z, j: st.median(u[j] for u in z); say('C1', len(far) > 50 and m(far, 0) < m(far, 1), f'{len(far) * .04:.0f} s where they differ: off by {m(far, 0):.2f} with 438, {m(far, 1):.2f} with 0; nearer with 438 in {100 * sum(u < w for u, w in far) / len(far):.0f} % of the rows' if far else 'no rows'); say('C2', abs(m(same, 0) - m(same, 1)) < .3, f'elsewhere {m(same, 0):.2f} and {m(same, 1):.2f}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
