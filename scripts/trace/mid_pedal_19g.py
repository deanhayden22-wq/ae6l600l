#!/usr/bin/env python3
"""Plan row 789, item 987: what does the new mid pedal of 20.19g add?

  The fourth file named 20.19g asks for up to 10 more torque at 37 to 64 % pedal, 2800 to 4800 rpm (docs/tune-state.md on main); in the program that opens the plate 2 to 7 points more.  "In the edit" = those rows.
  Zone that has knocked = 3000 to 3800 rpm, load 2.0 to 3.3.
  M1  how often the pedal is in the edit, by tune and per hour      M2  how long one stay is      M3  load reached in the edit, and the share in the zone that has knocked      M4  knock in the edit and in the zone: steps and events, by tune and by cam the map asks for      M5  5 % more load at the same moment (up to 0.9 psi more target): how many more seconds the zone gets
  M6  knock by pressure against the target: does the wastegate or the plate hold the boost there      Logs and bins are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import shift_cam_cells as S, check_19g as K
L = S.L; OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; p = None; rev = os.path.basename(os.path.dirname(f)).split()[-1]; g = S.grid(S.M.ROMS[rev]); last = -9; T = 0; stays = []; on = 0; H = collections.deque(maxlen=50); low = -9; base = collections.Counter(); nm = '/'.join(f.split('/')[-2:])
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, ped, pl, tim, fb, fl, mp, tg, iat, mph, cam, atm = (float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'Throttle', 'Timing', 'FBKC', 'FLKC', 'MAP', 'Trgt_Boost', 'IAT', 'MPH', 'avcs', 'ATM(psi)'))
        except Exception: continue
        if n < 400: continue
        T += .04; hit = p is not None and (fb - p[0] < -.9 or fl == -1 and fl - p[1] < -.9); p = fb, fl; ev = hit and t - last > 3
        if hit: last = t
        H.append(ped); low = t if ped < 20 else low
        if a * 60 / n >= 1 and n >= 1800 and mph > 8 and not (37 <= ped < 66 and 2600 <= n < 5000): base[0] += 1; base[1] += ev
        ed = 37 <= ped < 66 and 2600 <= n < 5000 and mph > 8; l = a * 60 / n; zo = 3000 <= n < 3800 and 2 <= l < 3.3
        if ed: on += .04
        elif on: stays.append(on); on = 0
        if ed or zo: o.append((rev, n, l, ped, pl, hit, ev, zo, ed, mp, tg + atm, tim, S.look(g, l, n), iat, K.torque(K.RQ_NEW, n, ped) - K.torque(K.RQ_OLD, n, ped) if ed and ped < 66 else 0, t - low, ped - min(H), nm, round(t, 1)))
    return rev, T, o, stays, base


if __name__ == '__main__':
    with Pool(4) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 2)
    R = [r for z in Z for r in z[2]]; E = [r for r in R if r[8]]; W = [r for r in R if r[7]]; hrs = sum(z[1] for z in Z) / 3600; D = collections.defaultdict(lambda: [0, 0.]); [D[z[0]].__setitem__(1, D[z[0]][1] + z[1] / 3600) for z in Z]; [D[r[0]].__setitem__(0, D[r[0]][0] + .04) for r in E]
    say('M1', len(E) > 2000, f'{len(E) * .04 / 60:.1f} minutes in {hrs:.0f} hours ({len(E) * .04 / hrs:.0f} s an hour); ' + ', '.join(f'{k} {v[0] / v[1]:.0f}' for k, v in D.items())); s = sorted(x for z in Z for x in z[3]); say('M2', len(s) > 100, f'{len(s)} stays, {md(s):.1f} s in the middle, longest {s[-1]:.1f}, over 2 s: {sum(x > 2 for x in s)}')
    c = collections.Counter(min(int(r[2] / .5) * .5, 3.5) for r in E); b = [r for r in E if r[7]]; say('M3', len(b) > 100, 'load in the edit: ' + ', '.join(f'{k:.1f} {v / len(E):.0%}' for k, v in sorted(c.items())) + f'; in the zone that has knocked {len(b) * .04:.0f} s ({len(b) / len(E):.0%}); the zone in all {len(W) * .04:.0f} s, {len(b) / len(W):.0%} of it with this pedal')
    def kn(v): return f'{sum(r[5] for r in v)} steps, {sum(r[6] for r in v)} events in {len(v) * .04:.0f} s'
    say('M4', len(W) > 1000, f'edit {kn(E)}; zone {kn(W)}'); [print(f'     zone, {n}: ' + kn(v)) for n, v in (('cam map 15 and more', [r for r in W if r[12] >= 15]), ('cam map under 15', [r for r in W if r[12] < 15]), ('this pedal', b), ('more pedal', [r for r in W if r[3] >= 66]), ('less pedal', [r for r in W if r[3] < 37]), ('20.18a and later', [r for r in W if r[0][:5] in ('20.19',) or r[0] == '20.18a']), ('20.19e and f', [r for r in W if r[0] in ('20.19e', '20.19f')]), ('air under 85 F', [r for r in W if r[13] < 85]), ('air over 100 F', [r for r in W if r[13] >= 100]))]
    N = [r for r in E if r[0][:5] == '20.19' or r[0] == '20.18a']; say('M4b', len(N) > 1000, 'the edit since 20.18a: ' + kn(N) + '; by load ' + ', '.join(f'{a} to {b_}: {kn([r for r in N if a <= r[2] < b_])}' for a, b_ in ((1, 1.5), (1.5, 2), (2, 3.3))) + '; by torque the new map adds ' + ', '.join(f'{a} to {b_}: {kn([r for r in N if a <= r[14] < b_])}' for a, b_ in ((-1, 2), (2, 6), (6, 11))))
    near = [r for r in E if 3000 <= r[1] < 3800 and 2 / 1.05 <= r[2] < 2]; say('M5', len(near) > 0, f'5 % more load at the same moment puts {len(near) * .04:.0f} s more into the zone beside {len(b) * .04:.0f} s ({len(near) / len(W):+.0%} for the zone in all)'); q = [r for r in b if r[10] > 15]; say('M6', len(q) > 100, f'in zone and edit pressure less target: {md(r[9] - r[10] for r in q):+.1f} psi in the middle, {sum(r[9] > r[10] - .5 for r in q) / len(q):.0%} of the rows at the target; plate {md(r[4] for r in q):.0f} %')
    base = [sum(z[4][k] for z in Z if z[0][:5] == '20.19' or z[0] == '20.18a') for k in (0, 1)]; ev = [r for r in N if r[6]]; rate = lambda e, n: 3600 * e / (n * .04); import math
    lam = len(N) * base[1] / base[0]; say('M7', len(ev) > 5, f'since 20.18a at load 1 and more over 1800 rpm: this pedal {rate(len(ev), len(N)):.0f} events an hour, all other pedal {rate(base[1], base[0]):.0f} ({base[1]} in {base[0] * .04 / 3600:.1f} h); expected here {lam:.1f}, seen {len(ev)}, in {len({r[17] for r in ev})} logs of {len({r[17] for r in N})}')
    f = lambda v: f'{sum(r[6] for r in v)} events in {len(v) * .04:.0f} s'; say('M8', sum(r[6] for r in N if .5 <= r[15] < 2) > sum(r[6] for r in N if r[15] < .5), 'by seconds since the pedal was under 20 %: ' + ', '.join(f'{a} to {b_}: {f([r for r in N if a <= r[15] < b_])}' for a, b_ in ((0, .5), (.5, 1), (1, 2), (2, 9999))) + '; pedal pressed 15 points or more in the last 2 s: ' + f([r for r in N if r[16] >= 15]) + ', less: ' + f([r for r in N if r[16] < 15])); [print(f'       {r[17]} {r[18]} s: {r[1]:.0f} rpm, load {r[2]:.2f}, pedal {r[3]:.0f}, plate {r[4]:.0f}, {r[9]:.0f} psi, timing {r[11]:.1f}, cam map {r[12]:.0f}, air {r[13]:.0f} F, {r[15]:.1f} s after the press') for r in ev]
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
