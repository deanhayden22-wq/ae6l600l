#!/usr/bin/env python3
"""Plan rows 1276 and 1280, item 1276: does scripts/after_a_drive.py say what its parts say, and does it read the new bytes right?

  A1  three days (12-31, 12-9, 7-29): runs to the end, the short answer holds the last line of check_car.py and every zone of score_log.py run alone; 7-29 is the day whose plate must stand out (item 958)
  A2  a copy of a log with the four columns of item 1277 added from rules (air conditioning from airflow, clutch and neutral from rpm / mph): all four read back at 95 % and more; with them turned round the numbers must fall      A3  an empty folder is refused      Logs are only read; the copy is a temporary file.
"""
import csv, glob, os, subprocess, sys, tempfile
H = os.path.dirname(os.path.abspath(__file__)); S = os.path.dirname(H); L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
sys.path[:0] = [S]
import after_a_drive as D


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(n, *a): return subprocess.run([sys.executable, os.path.join(S, n), *a], capture_output=True, text=True)


if __name__ == '__main__':
    o = []; look = ''
    for d in ('12-31 20.19f', '12-9 20.19e', '7-29 20.19c'):
        r = run('after_a_drive.py', L + d, '--short'); z = [x.strip() for x in run('score_log.py', L + d).stdout.splitlines() if ' min, ' in x]; o.append(r.returncode == 0 and run('check_car.py', L + d).stdout.strip().splitlines()[-1] in r.stdout and len(z) >= 5 and all(x in r.stdout for x in z)); look = next((x for x in r.stdout.splitlines() if 'warm idle' in x), '')
    say('A1', all(o) and 'plate 4.3 (20.19e 2.0, LOOK)' in look, f'{o}; 7-29: {look.strip()}'); got = []
    for turn in (0, 1):
        with tempfile.TemporaryDirectory() as t:
            R = list(csv.DictReader(open(sorted(glob.glob(L + '12-9 20.19e/log0001*.csv'))[0], errors='replace')))
            with open(os.path.join(t, 'log0001.csv'), 'w', newline='') as f:
                w = csv.DictWriter(f, [k for k in R[0] if k] + ['ACon', 'ThrClosed', 'Neutral', 'Clutch'], extrasaction='ignore'); w.writeheader()
                for q in R:
                    try: v = float(q['MPH']); x = [float(q['MAF']) > 4.5, float(q['Accelerator']) < .3, v < 2, False]
                    except (TypeError, ValueError): continue
                    q.update(zip(('ACon', 'ThrClosed', 'Neutral', 'Clutch'), (int(y != bool(turn)) for y in x))); w.writerow(q)
            s = D.new_bytes([os.path.join(t, 'log0001.csv')]); import re; got.append([int(x) for x in re.findall(r'(\d+) % of', s)])
    say('A2', len(got[0]) == 4 and min(got[0]) >= 95 and max(got[1]) <= 5, f'percent right, columns as built {got[0]}, turned round {got[1]}')
    with tempfile.TemporaryDirectory() as t: r = run('after_a_drive.py', t)
    say('A3', r.returncode == 2, r.stdout.strip()[:60]); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
