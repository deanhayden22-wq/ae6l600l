#!/usr/bin/env python3
"""Plan row 914, item 1115: do the findings of tonight's lines contradict each other?  The two that did, settled.

  L1  cruise at 28 g/s only, then boost: does boost get the learned fuel?  (item 697 says yes, item 913 says the value over 40 g/s hardly moves)
  L2  the same with 90 s at 43 g/s in closed loop added, as item 697 ran it
  L3  how often the car is in closed loop over 40 g/s, in the logs since 20.19c, at what speed
  L4  cruise stalk: which step stops the hold, the lowest (item 807) or the one of 30 to 50 % (item 217)?
Logs are only read.   lanes_compare.py [workers]"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_fuel_learning_maf as FL
import emu_editor_limits as M
import sh2e_emu as E
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def fuel(k):
    need, high = k; c = FL.Fuel('20.19e', 2800, .6).warm(); c.hold(0x6354, 4, 0); c.run(40000); c.flex *= need; c.run(90000)
    if high: c.go(4000, .65); c.run(90000)
    c.go(3300, 1.5); c.run(6000); return need, high, c.learned(), round(c.trims()[1], 1), round(14.7 * c.lam, 2)


def log(f):
    R = []; n = all_ = cl = 0.; V = []; A = []; run = best = 0.; p = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, maf, c, ect, mph, afl, rpm = (float(q[x]) for x in ('time', 'MAF', 'CL/OL', 'ECT', 'MPH', 'AFL', 'RPM'))
        except Exception: continue
        dt = 0 if p is None else t - p; p = t
        if not 0 < dt < .5 or ect < 167 or rpm < 500: run = 0; continue
        if mph > 5: all_ += dt
        if maf > 40:
            n += dt
            if c == 8: cl += dt; run += dt; V.append(mph); best = max(best, run); A += [afl] if run > 3 else []; continue
        run = 0
    return f[len(LOGS):], all_, n, cl, best, V, A


def stalk():
    """Every writer on the way from the stalk code [4484] to the buttons, then the hold permit 0x01A7A4 with each button byte set"""
    out = {}
    for name, bit in (('below 10 %', 1), ('10 to 30 %', 2), ('30 to 50 %', 4), ('50 to 70 %', 8)):
        e = E.Emu(M.ROMS['20.19c']); e.ram_u16(0xFFFF4484, bit | 16); e.ram_u16(0xFFFF5FEC, 500); [e.stub(a, r0=0) for a in (0x317C, 0x3190)]; e.steps = 0; e.call(0x01871E); e.steps = 0; e.call(0x018BC6)
        out[name] = [e.read_u8(0xFFFF0000 + a) for a in (0x5FC2, 0x5FC3, 0x5FD5, 0x5FD6, 0x5FCF)]
    return out


if __name__ == '__main__':
    w = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    F = sorted(f for r in ('20.19c', '20.19e', '20.19f') for f in glob.glob(LOGS + f'*{r}*/**/*.csv', recursive=True))
    with Pool(w) as p:
        a = p.map_async(fuel, [(1.06, 0), (1.06, 1)], 1); L = p.map(log, F, 1); a = a.get()
    for n, h, c, t, x in a: print(f'   needs {100 * (n - 1):.0f} % more, {"28 then 43 g/s" if h else "28 g/s only"}: four kept values {c} %, AFL in boost {t} %, mixture in boost {x}')
    say('L1', abs(a[0][3]) < 1 < a[0][2][2], f'learned at 28 g/s only ({a[0][2][2]} %): boost gets {a[0][3]} %')
    say('L2', a[1][3] > 3, f'with 90 s at 43 g/s: boost gets {a[1][3]} %')
    for r in ('20.19c', '20.19e', '20.19f'):
        X = [x for x in L if r in x[0]]; d = sum(x[1] for x in X); V = [v for x in X for v in x[5]]; AF = [v for x in X for v in x[6]]
        if d and V: print(f'   {r}: {len(X)} files, {d / 3600:.1f} h warm driving; over 40 g/s {sum(x[2] for x in X) / 60:.0f} min, of it closed loop {sum(x[3] for x in X) / 60:.1f} min = {60 * sum(x[3] for x in X) / d:.2f} min an hour; longest stay {max(x[4] for x in X):.0f} s; speed there {st.quantiles(V, n=10)[0]:.0f} to {st.quantiles(V, n=10)[8]:.0f} mph, middle {st.median(V):.0f}; settled AFL there {min(AF, default=0):+.2f} to {max(AF, default=0):+.2f}')
    say('L3', all(abs(v) < 2 for x in L for v in x[6]), 'AFL stays within 2 % in every log once the airflow has been over 40 g/s for 3 s')
    s = stalk(); print('   stalk step: [5FC2] set, [5FC3] resume, [5FD5], [5FD6], [5FCF]'); [print('  ', k, v) for k, v in s.items()]
    say('L4', s['below 10 %'][4] == 1 and all(s[k][4] == 0 for k in s if k != 'below 10 %') and s['30 to 50 %'][2] == 1, '[5FCF], which the hold permit needs at 0 (item 145), follows the lowest step only')
    print(('ALL PASS' if all(OK) else 'NOT ALL'), len(OK))
