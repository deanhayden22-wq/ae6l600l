#!/usr/bin/env python3
"""Plan row 919, item 1120: what moves when nothing changes for ten minutes?  The whole program of 20.19c with the simple car (whole_car.py), four steady states, 600 s each.

  Every 10 s: load, timing, mixture factor, injector time, plate, torque request, duty, boost target, cam target, and the terms that could drift (AFC, AFL, FBKC, FLKC, IAM, rear sensor shift, idle air parts).
  M1  largest move of each output after the first 60 s     M2  flag bytes that changed after 60 s, and when     M3  codes said after 60 s
  M4  afterwards 30 s more, looked at every 50 ms: largest move of load, timing, mixture, injector time, plate, duty, cam target; and the relief pulse of the tumble valves [90BA] in it
  ten_minutes.py [seconds] [workers]"""
import os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import whole_car as W, change_and_compare as D
ST = {'highway 3000 rpm': dict(rpm=3000., pedal=1.35, map=640., maf=2.25, speed=115.), 'light cruise 2200 rpm': dict(rpm=2200., pedal=1.15, map=430., maf=1.75, speed=85.),
      'idle': dict(rpm=900., pedal=.9, map=250., maf=1.4, speed=0.), 'full load 4000 rpm': dict(rpm=4000., pedal=4.2, map=1650., maf=3.7, speed=125.)}
MORE = (('AFC', 0x76D4, .005), ('AFL', 0x77DC, .005), ('FBKC', 0x81F0, .3), ('target shift', 0x77D8, .002), ('coolant', 0x6350, .5), ('knock advance', 0x8260, .01))


def run(k):
    n, T = k; c = W.Car('20.19c', ST[n], force={0x6354: 90.}, gear=5 if 'rpm' in n and 'full' not in n else 4 if n != 'idle' else 6); O = D.OUT + MORE; H_, fl = [], {}; old = None; q = len(c.e.said)
    for s in range(0, T, 10):
        lo = None; c.drive(10000)
        H_.append([c.f(a) for _, a, _ in O]); b = bytes(c.e.c.ram)
        if old is not None and s >= 60:
            for a in range(0x4000, 0xBFA0):
                if b[a] != old[a]: fl.setdefault(a, []).append((s + 10, old[a], b[a]))
        old = b
    fine = []; pulse = [0]
    for _ in range(600): c.drive(50); fine.append([c.f(a) for _, a, _ in O]); pulse.append(c.b(0x90BA))
    return n, H_, fl, [max(x) - min(x) for x in zip(*fine)], sum(pulse), sum(b > a for a, b in zip(pulse, pulse[1:])), [(round(t / 1000), str(x)) for t, x in c.e.said if t > 60000]


if __name__ == '__main__':
    T = int(sys.argv[1]) if len(sys.argv) > 1 else 600; import json
    L = {r['address'][6:]: r for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if r['address'].startswith('0xFFFF')}
    with get_context('fork').Pool(int(sys.argv[2]) if len(sys.argv) > 2 else 4) as p:
        for n, h, fl, mv, on, k, said in p.imap(run, [(n, T) for n in ST]):
            print('\n%s, %d s' % (n, T)); a = h[5:]
            for i, (o, _, t) in enumerate(D.OUT + MORE):
                v = [x[i] for x in a]; d = max(v) - min(v); print('   M1 %-15s at 60 s %9.3f   at the end %9.3f   range %8.3f %s' % (o, v[0], v[-1], d, '<-- moves' if d > t else ''))
            one = {x: v for x, v in fl.items() if len(v) <= 2 and '%04X' % x in L and L['%04X' % x]['comment'].startswith(('u8', '1 =', 'Byte', 'byte'))}
            print('   M2 single bytes that changed once or twice after 60 s: %d' % len(one)); [print('        %04X %-40s %s' % (x, L['%04X' % x]['name'][:40], v)) for x, v in sorted(one.items())[:25]]
            print('   M4 30 s at 50 ms: %s; [90BA] on %d times, %d ms in all' % (', '.join('%s %.3f' % (q[0], v) for q, v in zip(D.OUT + MORE, mv) if v > .0005) or 'nothing moves', k, 50 * on))
            print('   M3 codes after 60 s: %s' % (said or 'none'), flush=True)
