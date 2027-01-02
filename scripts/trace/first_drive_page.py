#!/usr/bin/env python3
"""Plan row 1225, item 1225: do the pages for the first 20.19g drives agree with the file on main and with the newest items?

  A1  the OBD check number worked out from the 20.19g on main stands in both pages as the one to expect, and the older ones are called old      A2  "Requested Torque" at 3600 rpm x 44 % in that file is the figure on the page      A3  every script the pages name exists      A4  no page still says a sunk threshold is the likely cause of the steps after a press
"""
import os, re, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(H, '..', '..'); sys.path[:0] = [H, os.path.dirname(H)]; OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


if __name__ == '__main__':
    import defs, emu_calibration_check_number as E
    b = subprocess.run(['git', 'show', 'fb8cf11:rom/AE5L600L 20g rev 20.19g.bin'], capture_output=True, cwd=ROOT).stdout; n = '%04X %04X' % E.cvn(b); P = {f: open(os.path.join(ROOT, 'docs', f), encoding='utf-8').read() for f in ('first-drives-20.19g.md', 'next-steps-with-the-car.md', 'knock.md')}; a, c, k = P.values()
    old = [l for l in c.split('\n') if '42AA B4AC' in l]; say('A1', n in a and n in c and all('older' in l for l in old), f'{len(b)} bytes, check number {n}')
    t = next(t for t in defs.load().tables if t.name == 'Requested Torque (Accelerator Pedal) SI-DRIVE Sport'); v = t.read(b); ax = [[float(x) for x in y.read(b)] for y in t.axes]; r = min(range(len(ax[1])), key=lambda i: abs(ax[1][i] - 3600)); q = min(range(len(ax[0])), key=lambda i: abs(ax[0][i] - 44)); say('A2', f'{v[r][q]:.1f}' in a, f'{v[r][q]:.1f} at {ax[1][r]:.0f} rpm x {ax[0][q]:.0f} %')
    s = {x for p in P.values() for x in re.findall(r'(scripts/[\w/]+\.py)', p)}; gone = sorted(x for x in s if not os.path.exists(os.path.join(ROOT, x))); say('A3', not gone, f'{len(s)} scripts named, missing: {gone}')
    say('A4', 'may be noise (item 1205)' not in a and '1224' in a and '1224' in c and '1224' in k, 'newest knock findings are on the pages'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
