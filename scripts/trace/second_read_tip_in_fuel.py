#!/usr/bin/env python3
"""Plan row 718, item 918: second reading of tip-in fuel (items 121, 495, 560): does the wideband show it where the rule says it starts?

  rule: extra pulses when the throttle PLATE moves 0.85 degrees or more in two passes (16 ms), if the amount reaches the minimum.  The log has one row per 40 ms in steps of 0.39 points;
  0.85 degrees in 16 ms is 2.5 points per row at an even speed (1 point = 0.84 degrees).  Tip-in fuel is in no logged channel, only the wideband can show it.
  a press = pedal opening in any warm 20.18 or 20.19 log, injectors on, no fuel cut before.  Value = wideband less fuel base, less the same before the press.
  T1  the values in the bins       L1  value 0.24 s after the press by plate speed, same pressure rise      L2  lean side and how long      L3  how many presses get it
Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, emu_editor_limits as M
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'IPW', 'ECT', 'FFB', 'AFR', 'Throttle', 'MAP', 'MPH')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; last = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) if k != 'ECT' or 'ECT' in q else -1. for k in K]
        except Exception: continue
        if v[3] == -1.: v[3] = 180. if R and v[0] - R[0][0] > 600 else 0.       # the May logs have no coolant channel: warm from ten minutes on
        if not R or v != R[-1]: R.append(v)
    for i in range(30, len(R) - 40):
        v = R[i]
        if v[3] < 170 or v[0] - last < 1.5 or v[8] < 8 or v[1] < 1300 or v[6] - R[i - 1][6] < 1.1 or max(R[j][6] - R[j - 1][6] for j in range(i - 6, i)) > 1.: continue
        B, W = R[i - 12:i], R[i:i + 30]
        if W[-1][0] - B[0][0] > 2.2 or min(x[2] for x in B + W[:20]) <= 0 or max(x[5] for x in B) > 15.8: continue
        last = v[0]; b = st.median(x[5] - x[4] for x in B)
        o.append((max(W[j][6] - (W[j - 1] if j else R[i - 1])[6] for j in range(12)), max(x[7] for x in W[:16]) - R[i - 1][7], [x[5] - x[4] - b for x in W]))
    return o


if __name__ == '__main__':
    d = defs.load(); T = [t for t in (d.tables.values() if isinstance(d.tables, dict) else d.tables) if getattr(t, 'address', None) and 'Minimum Tip-in' in t.name]; val = {}
    for t in T: val[t.name] = {n: round(t.read(M.ROMS[n])[0], 3) for n in M.ROMS}; print('  ', t.name, hex(t.address), dict(collections.Counter(val[t.name].values())), 'stock', val[t.name]['stock'])
    say('T1', all(abs(v[n] - v['20.19e']) < 1e-6 for v in val.values() for n in M.ROMS if re.match(r'20\.1[89]', n)), 'start values are the same in all 20.18 and 20.19 bins')
    with Pool(8) as p: O = [x for z in p.map(log, sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv')), 1) for x in z]
    at = lambda x: st.mean(x[2][5:8]); md = st.median; G = {}
    print(f'   {len(O)} presses.  Value 0.20 to 0.28 s after the first row of the press, pressure rise 1 to 4 psi, by fastest plate step:')
    for k in range(3, 10): G[k] = [at(x) for x in O if round(x[0] / .392) == k and 1 < x[1] < 4]; print(f'     {k * .392:.1f} points a row: {st.mean(G[k]):+.2f} give or take {2 * st.stdev(G[k]) / len(G[k]) ** .5:.2f}  ({len(G[k])} presses)') if len(G[k]) > 8 else None
    slow, fast = G[3] + G[4], G[6] + G[7] + G[8] + G[9]; say('L1', st.mean(slow) - st.mean(fast) > 2 * (st.stdev(fast) / len(fast) ** .5) + .2, f'slow presses (1.2 and 1.6) {st.mean(slow):+.2f}, fast (2.4 to 3.5) {st.mean(fast):+.2f}: the fast ones are {st.mean(slow) - st.mean(fast):.2f} AFR richer')
    OLD = [n for n in M.ROMS if M.ROMS[n][0xCC4A0:0xCC4A4] == bytes.fromhex('40000000')]; fs = [f for f in glob.glob(LOGS + '*/log*.csv') if (m := re.search(r'20\.1\d[a-g]?', f)) and m.group() in OLD]
    with Pool(8) as p: C = [x for z in p.map(log, sorted(fs), 1) for x in z]
    g = lambda a, b: [at(x) for x in C if a < x[0] < b and 1 < x[1] < 4]; cs, cf = g(0, 1.8), g(2.2, 3.7); print(f'   tunes with a plate start value of 2.0 in place of 0.85 ({", ".join(OLD)}), {len(fs)} logs: slow {st.mean(cs):+.2f} ({len(cs)}), fast {st.mean(cf):+.2f} give or take {2 * st.stdev(cf) / len(cf) ** .5:.2f} ({len(cf)})')
    say('C1', st.mean(cs) - st.mean(cf) < .5 * (st.mean(slow) - st.mean(fast)), f'control: with the higher start value the fast presses are only {st.mean(cs) - st.mean(cf):.2f} richer')
    for a, b, n in ((0, 1.8, 'slow'), (2.2, 3.7, 'fast')):
        q = [x for x in O if a < x[0] < b and 1 < x[1] < 4]; top = [max(x[2][3:22]) for x in q]; print(f'   {n}: leanest moment {md(top):+.2f} in the middle, {sorted(top)[len(top) * 9 // 10]:+.2f} in one of ten; mean value every 0.12 s: ' + ' '.join(f'{st.mean(x[2][j] for x in q):+.2f}' for j in range(0, 30, 3)))
    say('L2', md(max(x[2][3:22]) for x in O if x[0] < 1.8 and 1 < x[1] < 4) < 1.8, 'a slow press without tip-in fuel is about 1 AFR lean for 0.3 s, not more')
    n = [x for x in O if x[0] > 2.2]; say('L3', .02 < len(n) / len(O) < .3, f'{len(n)} of {len(O)} presses ({len(n) / len(O):.0%}) reach 2.35 points a row')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
