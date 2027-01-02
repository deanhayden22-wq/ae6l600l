#!/usr/bin/env python3
"""Plan rows 1292 to 1296, item 1292: does scripts/alarms.py find what means "stop and look", and how often did that happen in 2026?

  N1  all logs of 20.15 to 20.19f: hits by kind and tune group, per hour      N2  a calm log made by rule, then the same with each of the seven put in for a moment: nothing in the first, exactly the one put in each time; just under the limit nothing
  N3  after_a_drive.py shows the two boost hits of 8-8      Logs are only read; the made logs are temporary files.
"""
import collections, csv, glob, os, subprocess, sys, tempfile
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); S = os.path.dirname(H); sys.path[:0] = [S]
import alarms as A
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; EARLY = ('20.15', '20.16', '20.17', '20.17a', '20.18')
CALM = {'RPM': 3000, 'MAF': 80, 'Accelerator': 70, 'MAP': 26, 'ATM(psi)': 14.3, 'FBKC': 0, 'FLKC': 0, 'IAM': 1, 'wbo2': 12, 'FFB': 12, 'wgdc': 60, 'ECT': 190, 'IPW': 8}
PUT = {'boost': ({'MAP': 35}, {'MAP': 34.2}), 'knock': ({'FBKC': -2.8}, {'FBKC': -2.1}), 'learning': ({'IAM': .9375}, {}), 'lean': ({'wbo2': 12.8}, {'wbo2': 12.6}), 'duty': ({'wgdc': 0, 'MAP': 27}, {'wgdc': 5, 'MAP': 27}), 'hot': ({'ECT': 230}, {'ECT': 224}), 'injectors': ({'IPW': 40}, {'IPW': 39.9})}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def made(put):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'log0001.csv')
        with open(p, 'w', newline='') as f:
            w = csv.DictWriter(f, ['time', *CALM]); w.writeheader()
            for i in range(1000): w.writerow({'time': i * .04, **CALM, **(put if 300 <= i < 500 else {})})
        return [x[0] for x in A.scan(p)]


def one(f):
    t = n = 0
    for q in csv.DictReader(open(f, errors='replace')): n += 1
    return os.path.basename(os.path.dirname(f)), n * .04 / 3600, [x[0] for x in A.scan(f)]


if __name__ == '__main__':
    with Pool(3) as p: Z = p.map(one, A.files([d for d in sorted(glob.glob(L + '*20.1*')) if os.path.isdir(d)]), 2)
    hrs = collections.Counter(); C = collections.defaultdict(collections.Counter)
    for d, h, k in Z: g = '20.15 to 20.18' if d.split()[-1] in EARLY else '20.18a to 20.19f'; hrs[g] += h; C[g].update(k)
    say('N1', len(hrs) == 2, '; '.join(f'{g}, {hrs[g]:.0f} h: ' + (', '.join(f'{k} {n} ({n / hrs[g]:.1f} an hour)' for k, n in C[g].items()) or 'none') for g in hrs)); got = {k: (made(a), made(b)) for k, (a, b) in PUT.items()}
    say('N2', made({}) == [] and all(a == [k] and b == [] for k, (a, b) in got.items()), f'calm {made({})}; put in / just under: {got}'); r = subprocess.run([sys.executable, os.path.join(S, 'after_a_drive.py'), L + '8-8 20.19c', '--short'], capture_output=True, text=True).stdout
    say('N3', r.count(', boost 22.3') == 2, next((x.strip() for x in r.splitlines() if 'STOP AND LOOK' in x), 'no line')); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
