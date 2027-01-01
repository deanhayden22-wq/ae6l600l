#!/usr/bin/env python3
"""Re-check of items 418 and 459 (2026-12-31): where in the rpm x outside pressure grid the boost-limit fuel cut comes
before P0108.  Items 418 / 459 tried only the top cell of 0x0D2560, 4400 rpm and 14.4 psi outside.  About 20 seconds."""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_map_sensor_limits as M
from emu_editor_limits import ROMS
PSI = M.PSI; UNDER = 1880.  # mmHg, just under the P0108 limit of 1886, so that code can never come
OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
cuts = lambda n, press, rpm, atm: M.cut_passes(ROMS[n], press, rpm=rpm, atm=atm / PSI, n=80) is not None
def lowest(n, rpm, atm): return next((p for p in range(6, 26) if cuts(n, (atm + p) / PSI, rpm, atm)), None)
if __name__ == '__main__':
    for n in ('20.19c', '20.19f'):
        g = {atm: [r for r in (2000., 2200., 2400., 3000., 4400., 6000.) if cuts(n, UNDER, r, atm)] for atm in (12.9, 13.3, 13.7, 14.4, 14.7)}
        print(n, 'outside psi: rpm where the cut comes with pressure just under the P0108 limit', g)
        say('G1 ' + n, all(g[a] == [2000., 2200.] for a in (13.7, 14.4, 14.7)), 'from 13.7 psi outside the cut comes first only at 2200 rpm and under')
        say('G2 ' + n, all(len(g[a]) == 6 for a in (12.9, 13.3)), 'at 13.3 psi outside and less it comes first at every rpm')
    b = {(r, a): lowest('20.19f', r, a) for r, a in ((1500., 14.4), (2000., 14.4), (2200., 14.4), (4400., 12.9))}
    say('G3', b == {(1500., 14.4): 9, (2000., 14.4): 12, (2200., 14.4): 19, (4400., 12.9): 19}, f'20.19f: whole psi of boost from which it cuts (rpm, outside psi): {b}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
