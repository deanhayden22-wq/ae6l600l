#!/usr/bin/env python3
"""Plan row 708, item 908: why the logged boost target did not always match its table.

  T1     the law of 0x0139F0 run in the emulator: table(torque, rpm) x comp(coolant) x comp(intake air) x factor(rpm, outside) x [5CF4], less outside [6898]
  L1..L4 the same law on all 20.19c / 20.19e logs, rows with the pedal down and a target over 5 psi
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from second_read_duty import one
from second_read_injector_pulse import grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); PSI = .01933677; OK = []
KEYS = ('time', 'RPM', 'RQTQ', 'ATM(psi)', 'IAT', 'Trgt_Boost', 'Accelerator')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


def emu():
    from sh2e_emu import Emu
    bad = n = 0; worst = 0.
    for name in ('20.19c', '20.19e'):
        r = M.ROMS[name]; T = grid(r, 0xAA9F0); ia = one(r, 0xAA974); ec = one(r, 0xAA900); at = grid(r, 0xAA99C)
        for out in (620., 700., 730., 745., 760.):
            for rpm in (1500., 2900., 3600., 5300.):
                for tq in (150., 245., 330.):
                    for iat in (10., 60.):
                        e = Emu(r)
                        for a, v in ((0x6898, out), (0x8558, tq), (0x6624, rpm), (0x6350, 90.), (0x6364, iat)): e.ram_f32(0xFFFF0000 + a, v)
                        e.call(0x013B1A); e.call(0x013B00); e.call(0x0139F0)
                        got = struct.unpack('>f', struct.pack('>I', e.read_u32(0xFFFF5CA4)))[0]; f = at(out, rpm)
                        want = T(tq, rpm) * ia(iat) * ec(90.) * f - out; n += 1; worst = max(worst, abs(got - want))
    return n, worst


def log(f):
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; T = grid(r, 0xAA9F0); ia = one(r, 0xAA974); R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in KEYS]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(3, len(R) - 2):
        x = R[i]
        if x[6] < 3 or x[1] < 1200 or x[5] <= 5: continue
        W = R[i - 2:i + 2]; fac = ia((x[4] - 32) / 1.8) * PSI; c = [T(a[2], b[1]) * fac - x[3] for a in W for b in W]
        lo, hi = min(c), max(c); still = max(w[1] for w in W) - min(w[1] for w in W) < 40 and max(w[2] for w in W) - min(w[2] for w in W) < 1
        here = T(x[2], x[1]) * fac
        o.append((x[5] - here + 14.696, x[5] - here + x[3], 0 if lo <= x[5] <= hi else min(abs(x[5] - lo), abs(x[5] - hi)), still, x[3], f[len(LOGS):]))
    return o


if __name__ == '__main__':
    with Pool(8) as p: a = p.apply_async(emu); L = [x for o in p.imap(log, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv'))) for x in o]; n, w = a.get()
    say('T1', w < .01, f'{n} points in the emulator, worst difference {w:.4f} mmHg: the target is an absolute pressure, outside pressure is taken off last')
    share = lambda X, i, t=.3: sum(abs(x[i]) < t for x in X) / len(X)
    say('L1', share(L, 0) < .4 and share(L, 1) > .68, f'{len(L)} rows over 5 psi within 0.3 psi of the table: {share(L, 0):.1%} when 14.7 is taken off, {share(L, 1):.1%} when the logged outside pressure is')
    S = [x for x in L if x[3]]; say('L2', share(S, 1) > .9, f'rpm and torque standing still over four log rows (40 rpm, 1 unit of torque): {len(S)} rows, {share(S, 1):.1%}')
    say('L3', share(L, 2) > .985, f'all rows, torque and rpm each taken from any of four neighbouring log rows: {share(L, 2):.1%} within 0.3 psi, {share(L, 2, .05):.1%} within 0.05')
    B = collections.defaultdict(list); [B[round(x[4], 1)].append(x[1]) for x in S]; B = {k: st.median(v) for k, v in sorted(B.items()) if len(v) > 100}
    say('L4', all(abs(v) < .08 for v in B.values()), 'middle difference by logged outside pressure: ' + ', '.join(f'{k} psi {v:+.2f}' for k, v in B.items()))
    rest = collections.Counter(x[5] for x in L if x[2] >= .3); print('left over:', sum(rest.values()), 'rows, most in', rest.most_common(3))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
