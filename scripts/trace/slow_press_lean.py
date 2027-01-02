#!/usr/bin/env python3
"""Plan row 727, item 927: the short lean moment after a slow pedal press (too slow for tip-in fuel): how deep, what it grows with, and which fuel term answers it.

  lean = front sensor / FFB x (1 + AFC + AFL), less the same before the press: the share of air the ECU's sum did not put fuel on
  L1  depth against pressure rise   L2  by rpm   L3  by pressure before the press
  E1  the logged middle press of three rpm bands through the whole program: load-rise fuel [73B4] in 20.19e, with stock's rows of "Tau Input A Rising Load Activation",
      with a third of the dead band 0x0ACD34, and with the gain 0x0CBE20 at 0.05
Logs are only read.
"""
import csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; NN = ('20.19e', 'stock rows', 'third of the dead band', 'gain 0.05'); BANDS = ((1800, 2300), (2300, 2800), (2800, 3500))
K = ('time', 'RPM', 'IPW', 'ECT', 'FFB', 'AFR', 'Throttle', 'MAP', 'MPH', 'AFC', 'AFL', 'MAF', 'Accelerator')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; last = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(30, len(R) - 40):
        v = R[i]
        if v[0] - last < 1.5 or v[8] < 8 or v[1] < 1300 or v[3] < 170 or v[6] - R[i - 1][6] < .35 or R[i + 8][6] - R[i - 1][6] < 1.5 or max(abs(R[j][6] - R[j - 1][6]) for j in range(i - 8, i)) > .3: continue
        B, W = R[i - 10:i], R[i:i + 30]
        if W[-1][0] - B[0][0] > 1.8 or min(x[2] for x in B + W) <= 0 or max(x[5] for x in B) > 15.8 or max(W[j][6] - (W[j - 1] if j else R[i - 1])[6] for j in range(12)) > 1.8: continue
        e = lambda x: x[5] / x[4] * (1 + (x[9] + x[10]) / 100); b = st.median(map(e, B)); last = v[0]
        o.append((max(x[7] for x in W[:14]) - R[i - 1][7], v[1], R[i - 1][7], [100 * (e(x) / b - 1) for x in W], [x[7] for x in [R[i - 1]] + W[:25]], [x[11] for x in [R[i - 1]] + W[:25]], [x[12] for x in [R[i - 1]] + W[:25]], [x[1] for x in [R[i - 1]] + W[:25]]))
    return o


def run(a):
    import rom_checksum, whole_car as W
    n, P, V, D, N = a; M = W.M; r = bytearray(M.ROMS['20.19e']); r[0xCD6E6:0xCD746] = M.ROMS['stock'][0xCD6E6:0xCD746]; M.ROMS['stock rows'] = bytes(rom_checksum.fix(r))
    r = bytearray(M.ROMS['20.19e']); d = struct.unpack('>I', r[0xACD34 + 8:0xACD34 + 12])[0]; r[d:d + 16] = struct.pack('>8H', *[v // 3 for v in struct.unpack('>8H', r[d:d + 16])]); M.ROMS['third of the dead band'] = bytes(rom_checksum.fix(r))
    r = bytearray(M.ROMS['20.19e']); r[0xCBE20:0xCBE24] = struct.pack('>f', .05); M.ROMS['gain 0.05'] = bytes(rom_checksum.fix(r))
    from emu_knock_whole_program import volts
    s = lambda k: dict(rpm=N[k], pedal=D[k], map=P[k] / .01933677, maf=volts('20.19e', V[k]), speed=N[k] / 45.)
    c = W.Car(n, s(0), force={0x6354: 90., 0x6350: 85., 0x971C: 0, 0x9704: 0}); c.drive(20000); z = [(c.f(0x73B4), c.f(0x7B8C), c.f(0x7BCC))]
    for k in range(1, len(P)):
        c.state(s(k)); c.drive(40); z.append((c.f(0x73B4), c.f(0x7B8C), c.f(0x7BCC)))
    return n, [[100 * (x[j] - z[0][j]) for x in z] for j in range(3)]


if __name__ == '__main__':
    with Pool(8) as p: O = [x for z in p.map(log, sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv')), 1) for x in z if x[0] > .5]
    cv = lambda q: [st.mean(x[3][j] for x in q) for j in range(30)]; C = {}
    def row(n, q):
        if len(q) < 25: return None
        v = cv(q); k = max(range(20), key=lambda j: v[j]); C[n] = v[k]; t = next((j for j in range(k, 30) if v[j] < v[k] / 2), 30) - next(j for j in range(k + 1) if v[j] > v[k] / 2)
        print(f'   {n:26} {len(q):5} presses, rise {st.mean(x[0] for x in q):.1f} psi: leanest {v[k]:+5.1f} % after {k * .04:.2f} s, more than half of that for {t * .04:.2f} s'); return v[k]
    a = [row(f'rise {a} to {b} psi', [x for x in O if a <= x[0] < b]) for a, b in ((.5, 1), (1, 1.5), (1.5, 2), (2, 3), (3, 5))]; a = [x for x in a if x]
    say('L1', all(x < y for x, y in zip(a, a[1:])), 'the lean moment grows with the pressure rise: ' + ' / '.join(f'{x:.1f} %' for x in a))
    M_ = [x for x in O if 1 < x[0] < 3]; b = [row(f'{a} to {b} rpm', [x for x in M_ if a <= x[1] < b]) for a, b in ((1300, 1800),) + BANDS + ((3500, 5000),)]; b = [x for x in b if x]
    say('L2', b[0] > 1.5 * b[-1], 'it is deepest at low rpm')
    c = [row(f'{a} to {b} psi before', [x for x in M_ if a <= x[2] < b]) for a, b in ((3, 6), (6, 9), (9, 12), (12, 16))]; c = [x for x in c if x]
    say('L3', c[0] > 2 * c[-1], 'and deepest from a closed throttle')
    J = []
    for lo, hi in BANDS:
        q = [x for x in M_ if lo <= x[1] < hi]; J += [(n,) + tuple([st.mean(x[k][j] for x in q) for j in range(26)] for k in (4, 5, 6, 7)) for n in NN]
    with Pool(12) as p: Z = p.map(run, J, 1)
    for k, (lo, hi) in enumerate(BANDS):
        e, s = Z[4 * k][1], Z[4 * k + 1][1]; print(f'   {lo} to {hi} rpm, pressure {J[4 * k][1][0]:.1f} to {max(J[4 * k][1]):.1f} psi: load-rise fuel peaks at {max(e[0]):.1f} % in 20.19e, {max(s[0]):.1f} % with stock rows; [7B8C] {max(e[1]):.1f} %, [7BCC] {max(e[2]):.1f} %; lean moment in the log {C[f"{lo} to {hi} rpm"]:.1f} %')
        for n, z in Z[4 * k:4 * k + 4]: print(f'       {n:24} every 0.12 s: ' + ' '.join(f'{v:4.1f}' for v in z[0][1::3]))
    pk = lambda k, j: max(Z[4 * k + j][1][0]); R3 = range(3)
    say('E1', all(abs(pk(k, 1) - pk(k, 0)) < .2 for k in R3), 'the three coolant rows the tune changed make no difference for a press this slow')
    say('E2', all(pk(k, 3) > 2 * pk(k, 0) for k in R3), 'the gain 0x0CBE20 at 0.05 in place of 0.02 does: peak ' + ' / '.join(f'{pk(k, 3):.1f}' for k in R3) + ' %')
    say('E3', all(0 <= pk(k, 2) - pk(k, 0) < .5 for k in R3), 'a third of the dead band moves the peak hardly: ' + ' / '.join(f'{pk(k, 2):.1f}' for k in R3) + ' %')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
