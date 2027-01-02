#!/usr/bin/env python3
"""Plan row 1254, item 1254: which number adds load-rise fuel on a cold engine only, and how much driving would it touch?

  The undefined tables 0x0AD810 / 0x0AD82C (coolant down, pressure across) multiply the load-rise fuel.  Whole program of 20.19e, 2800 rpm in 4th, load 1.0 up by 0.075 in 0.28 s (as item 1239), at 20, 50 and 85 C coolant, as is and with every row up to 60 C raised by half (the 70 C row by a quarter).
  A1  the edit adds fuel when cold      A2  control: with the engine warm nothing changes      A3  minutes of driving by coolant and load in all logs of 20.17 to 20.19f      Logs are only read.
"""
import csv, glob, os, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
OK = []; REC = (0xAD810, 0xAD82C)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    import rom_checksum, desc_types as D, whole_car as W; from emu_knock_whole_program import volts
    which, ect = k; M = W.M; n = f'cold {which}'; r = bytearray(M.ROMS['20.19e'])
    if which != 'as is':
        for a in REC:
            if which not in ('both', hex(a)): continue
            n16, n3 = struct.unpack('>HH', r[a:a + 4]); t = struct.unpack('>I', r[a + 4:a + 8])[0]; y = struct.unpack(f'>{n16}f', r[t:t + 4 * n16]); d = struct.unpack('>I', r[a + 12:a + 16])[0]; assert y[0] == -40 and y[-1] == 110
            for i in range(n3):
                for j, e in enumerate(y): p = d + 2 * (i * n16 + j); v = struct.unpack('>H', r[p:p + 2])[0]; r[p:p + 2] = struct.pack('>H', min(65535, round(v * (1.5 if e <= 60 else 1.25 if e == 70 else 1))))
    M.ROMS[n] = bytes(rom_checksum.fix(r)); s = lambda L: dict(rpm=2800., pedal=1.9, map=L / .08 / .01933677, maf=volts('20.19e', L * 2800 / 60), speed=75.); C = W.Car(n, s(1.), force={0x6354: 90., 0x6350: float(ect), 0x971C: 0, 0x9704: 0}); C.drive(6000); z = C.f(0x73B4); o = []
    for i in range(1, 51): C.state(s(1 + .075 * min(i * .02, .56) / .28)); C.drive(20); o.append(100 * (C.f(0x73B4) - z))
    return k, max(o)


def mins(f):
    T = [0] * 9
    for q in csv.DictReader(open(f, errors='replace')):
        try: e, r, m, v = [float(q[k]) for k in ('ECT', 'RPM', 'MAF', 'MPH')]
        except Exception: continue
        if v < 3 or e > 250: continue
        b = 3 * (0 if e < 140 else 1 if e < 167 else 2); L = m * 60 / max(r, 1); T[b] += 1; T[b + 1] += L >= .7; T[b + 2] += L >= 1
    return T


if __name__ == '__main__':
    with Pool(3) as p:
        R = dict(p.map(run, [(w, e) for w in ('as is', 'both', hex(REC[0]), hex(REC[1])) for e in (20, 50, 85)], 1)); Z = p.map(mins, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f], 2)
    for w in ('as is', 'both', hex(REC[0]), hex(REC[1])): print(f'     {w}: ' + ', '.join(f'{R[w, e]:.1f} % at {e} C' for e in (20, 50, 85)))
    say('A1', R['both', 20] > 1.2 * R['as is', 20] and R['both', 50] > 1.2 * R['as is', 50], 'more fuel at 20 and 50 C'); say('A2', abs(R['both', 85] - R['as is', 85]) < .05, 'none at 85 C'); T = [sum(z[i] for z in Z) * .04 / 60 for i in range(9)]
    say('A3', T[6] > 100, '; '.join(f'{n}: {T[3 * i]:.0f} minutes moving, {T[3 * i + 1]:.0f} at load 0.7 and more, {T[3 * i + 2]:.0f} at 1.0' for i, n in enumerate(('under 60 C', '60 to 75 C', '75 C and over')))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
