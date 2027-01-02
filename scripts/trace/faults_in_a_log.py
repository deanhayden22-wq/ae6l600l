#!/usr/bin/env python3
"""Plan row 1716: what does each fault mode look like in an ordinary log?  The cells behind the logged columns of logs/logcfg.txt, read with one sensor wire at 0 V or 5 V, the whole program running (model of emu_sensor_failures.py, item 467).

    python3 scripts/trace/faults_in_a_log.py        20.19e, cruise and full pedal, about 2 minutes on a free machine; W1 to W5 at the end
    "(tables use)" is what the maps are read with, the other names are log columns."""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_sensor_failures as S
# logged column: cell, and the value as the log shows it (the cells of docs/ssm-ids.md)
COL = {'ECT': (0x4144, lambda x: x * 1.8 + 32), 'IAT': (0x4128, lambda x: x * 1.8 + 32), 'MAF': (0x63C4, float), 'MAP': (0x620C, lambda x: x * .0193368), 'ATM(psi)': (0x689C, lambda x: x * .0193368),
       'Timing': (0x7E90, float), 'FBKC': (0x81F0, float), 'FLKC': (0x828C, float), 'IAM': (0x3234, float), 'wgdc': (0x5C98, float), 'Trgt_Boost': (0x5CA4, lambda x: x * .0193368), 'RQTQ': (0x8558, float), 'Accelerator': (0x64D8, float),
       'Throttle': (0x62D4, float), 'IPW': (0x7D84, lambda x: x / 1000), 'avcs': (0x9168, float)}
S.F.clear(); S.F.update({k: v[0] for k, v in COL.items()}); S.F.update({'(tables use) ECT': 0x6350, '(tables use) IAT': 0x6364})
SHOW = {**{k: v[1] for k, v in COL.items()}, '(tables use) ECT': COL['ECT'][1], '(tables use) IAT': COL['IAT'][1]}


if __name__ == '__main__':
    J = [('20.19e', st, s, v) for st in S.STATE for s, v in [(None, 0)] + [(s, v) for s in S.SENSOR for v in (0, 5)]]
    base = {}; G = {}; ok = []
    def show(r):
        k, _, b, said, _, ev, bad = r; h = base[k[1]]; G[k[1:]] = {n: SHOW[n](v) for n, v in b.items()}
        print(f'  {k[1]}, {k[2]} at {k[3]} V: {[x[1] for x in said]}', {n: (round(SHOW[n](h[n]), 1), round(SHOW[n](v), 1)) for n, v in b.items() if abs(SHOW[n](v) - SHOW[n](h[n])) > .3}, flush=True)
    with Pool(4) as p:
        for r in p.imap(S.job, J, 1):
            if r[0][2] is None: base[r[0][1]] = r[2]; print(r[0][1], 'healthy:', {k: round(SHOW[k](v), 1) for k, v in r[2].items()}, flush=True)
            else: show(r)
    def tell(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)
    g = lambda s, v, n, st='full pedal': G[st, s, v][n]; near = lambda a, b, d=1.: abs(a - b) <= d; ST = list(S.STATE)
    tell('W1', all(near(g('coolant', v, 'ECT', st), e) and near(g('coolant', v, '(tables use) ECT', st), 158) for v, e in ((0, 248), (5, -40)) for st in ST), 'broken coolant wire: the log shows 248 or -40 F, the tables are read with 158')
    tell('W2', all(near(g('intake air', v, 'IAT', st), e) and near(g('intake air', v, '(tables use) IAT', st), 68) for v, e in ((0, 248), (5, -40)) for st in ST), 'broken intake air wire: the log shows 248 or -40 F, the tables are read with 68')
    tell('W3', all(near(g('MAF', v, 'MAF', st), e) for v, e in ((0, 1.1), (5, 440.6)) for st in ST), 'broken airflow wire: logged airflow 1.1 or 440.6 g/s')
    tell('W4', all(near(g('knock', v, 'FBKC'), -5, .01) and g('knock', v, 'FBKC', 'cruise') == 0 for v in (0, 5)), 'knock sensor wire: FBKC -5.00 at full pedal, 0 at light cruise')
    tell('W5', all(g(s, v, 'Accelerator') < 15.5 and g(s, v, 'IPW') < .1 for s in ('pedal 1', 'pedal 2') for v in (0, 5)) and all(g(s, v, 'Accelerator') > 99 and g(s, v, 'IPW') < .1 for s in ('plate 1', 'plate 2') for v in (0, 5)), 'pedal wire: the logged pedal is held at 15 %; no fuel in both the pedal and the plate case')
    print(f'ALL PASS {len(ok)}' if all(ok) else 'FAIL'); sys.exit(not all(ok))
