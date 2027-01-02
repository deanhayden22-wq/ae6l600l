#!/usr/bin/env python3
"""Row 701: the rev limiter and the 0x0F1000 patch: own model beside the ROM code in six bins (E1, E2), then looked for in the car's own logs (R1..): injector
pulse 0 with the pedal down.  Revisions 20.8 to 20.11 had
flat-foot shifting (0x0F1054 = 2000: 4700 rpm with byte [65D0] = 1 while moving), 20.12 and later have 0.  So these old logs also show which way [65D0] reads.
Logs are not in the repo: reads ~/personal/ae6l600l/logs.  About half a minute."""
import csv, glob, os, random, re, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
L = os.environ.get('ROM_LOGS', os.path.expanduser('~/personal/ae6l600l/logs')) + '/'
import sh2e_emu as T, emu_editor_limits as M
C = ('time', 'RPM', 'MPH', 'IPW', 'Accelerator', 'MAP', 'FFB')
OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


fl = lambda r, a: struct.unpack('>f', r[a:a + 4])[0]
def fuzz(name):
    """0x03B668 with the patch: model read from the bytes.  Returns mismatches, trials, times each limit was the one in force"""
    r = M.ROMS[name]; rnd = random.Random(701); e = T.Emu(r); e.stub(0x3D2FC); bad = 0; used = {}; A = lambda a: 0xFFFF0000 | a; pat = name != 'stock'
    W = (A(0x7CB8), A(0x7CB9), A(0x7CBA)); last = [0, 0, 0]; n = 3000
    for _ in range(n):
        v = rnd.choice((0., 5., 8., 8.1, 30., 120.)); clutch = rnd.choice((0, 1)); mp = rnd.choice((300., 760., 1259., 1261., 1700.)); man = rnd.choice((1, 1, 0))
        neutral, nb, g, gb = rnd.choice((0, 1)), rnd.choice((0, 3)), rnd.choice((2, 5, 7)), rnd.choice((0, 3))
        off = (2700. if v < fl(r, 0xF104C) else fl(r, 0xF1054) if clutch == 1 else 0.) if pat else 0.
        rpm = float(rnd.choice((3990, 4010, 4690, 4710, 6660, 6690, 6710, 3000, rnd.randrange(3900, 6800))))
        [e.ram_f32(A(a), x) for a, x in ((0x6624, rpm), (0x65FC, v), (0x620C, mp))]
        for a, x in ((0x65D0, clutch), (0x65C5, man), (0x65C0, neutral), (0x971D, nb), (0x5E95, g), (0x971C, gb)): e.ram_u8(A(a), x)
        for a, x in zip(W, last): e.ram_u8(a, x)
        x = rpm + off; c, a, b = last
        a = 1 if x >= fl(r, 0xCC500) else 0 if x < fl(r, 0xCC504) else a
        b = 1 if x >= fl(r, 0xCC510) else 0 if x < fl(r, 0xCC514) else b
        second = man != 1 and (neutral == 1 or nb) and (g in (5, 7) or gb)
        c = 1 if (b if second else a) else 0 if mp < fl(r, 0xCC518) else c
        e.call(0x3B668); got = [e.read_u8(a) for a in W]; bad += got != [c, a, b]; last = [c, a, b]
        used[int(6700 - off)] = used.get(int(6700 - off), 0) + 1
    return name, bad, n, used


def old(f):
    """True for the time of 20.8 to 20.11 (logs to 11 May), False from 20.12 on (17 May)"""
    d = f[len(L):]
    if d.startswith(('Older', 'April')): return True
    m = re.match(r'(\d+)-(\d+)', d); return m and (int(m[1]), int(m[2])) <= (5, 12)


def one(f):
    R, seen = [], set()
    rd = csv.DictReader(open(f, errors='replace'))
    if not set(C) <= set(rd.fieldnames or []): return None
    for r in rd:
        try: x = tuple(float(r[k]) for k in C)
        except Exception: continue
        if x[:2] in seen: continue
        seen.add(x[:2]); R.append(x)
    ratio = lambda x: x[2] * 1609.344 / max(x[1], 1)
    def in_gear(i):
        """ratio steady within 2 % over half a second: engine and wheels tied together, clutch out"""
        v = [ratio(x) for x in R[max(0, i - 6):i + 7]]; return len(v) == 13 and min(v) > 7 and max(v) / min(v) < 1.04
    cuts, kept, free = [], 0, 0; i = 12
    while i < len(R) - 12:
        t, rpm, mph, ipw, ped, mp, ffb = R[i]
        if ipw == 0 and ped > 3 and rpm > 1200 and min(x[4] for x in R[i - 8:i]) > 3:
            j = i
            while j + 1 < len(R) and R[j + 1][3] == 0: j += 1
            near = R[i - 2:i + 1]
            cuts.append(dict(f=f[len(L):], row=i, n=j - i + 1, rpm=max(x[1] for x in near), mph=mph, ped=ped, map=mp,
                             low=[(x[1], x[5]) for x in R[i:j + 1]], back=(R[j + 1][1], R[j + 1][5], R[j + 1][4]) if j + 1 < len(R) else None))
            i = j + 1; continue
        if 4780 < rpm < 6600 and ped > 8 and mph > 8 and ipw > 0:
            if in_gear(i): kept += 1
            elif i > 3 and all(4780 < x[1] < 6600 and x[4] > 8 for x in R[i - 3:i + 3]) and max(ratio(x) for x in R[i - 3:i + 3]) / min(ratio(x) for x in R[i - 3:i + 3]) > 1.06: free += 1
        i += 1
    return f, cuts, kept, free, len(R)


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '**/*.csv', recursive=True)) if re.search(r'/log\d+\.csv$|/Older/[34]-\d+( black| big)?\.csv$', f) and '_stale' not in f]
    with Pool(8) as p:
        ez = p.map(fuzz, ('stock', '20.8 tiny wrex', '20.11', '20.12', '20.19c', '20.19g')); res = [x for x in p.map(one, fs, chunksize=1) if x]
    say('E1', not any(b for _, b, _, _ in ez), 'own model of 0x03B668 + patch beside the ROM code: ' + ', '.join(f'{n} {b} of {k} differ' for n, b, k, _ in ez))
    say('E2', all(sorted(u) == ([6700] if n == 'stock' else [4000, 4700, 6700] if n in ('20.8 tiny wrex', '20.11') else [4000, 6700]) for n, _, _, u in ez), 'limits met: ' + ', '.join(f'{n} {sorted(u)}' for n, _, _, u in ez))
    done = set(); old_c, new_c, K, F, N = [], [], [0, 0], [0, 0], 0
    for f, cuts, kept, free, n in res:
        o = old(f); N += n; K[not o] += kept; F[not o] += free
        for c in cuts:
            k = (round(c['rpm'], 1), c['mph'], c['ped'], c['n'])
            if k not in done: done.add(k); (old_c if o else new_c).append(c)
    print('logs', len(res), 'rows', N)
    for c in old_c + new_c: print('   %-28s row %6d: %2d rows without fuel, rpm %4.0f, %2.0f mph, pedal %3.0f, MAP %4.1f psi absolute, back at %s' % (c['f'], c['row'], c['n'], c['rpm'], c['mph'], c['ped'], c['map'], tuple(round(v, 1) for v in c['back'])))
    stand = [c for c in old_c + new_c if c['mph'] < 5]; move = [c for c in old_c if c['mph'] >= 5]
    say('R1', stand and all(3960 <= c['rpm'] <= 4040 for c in stand), f'standing: {len(stand)} cuts, at {sorted(round(c["rpm"]) for c in stand)} rpm (limit 4000)')
    say('R2', len(move) > 15 and min(c['rpm'] for c in move) >= 4680, f'20.8 to 20.11, moving: {len(move)} cuts, lowest at {min(c["rpm"] for c in move):.0f} rpm (flat-foot limit 4700)')
    say('R3', K[0] > 200, f'20.8 to 20.11: {K[0]} rows in gear between 4780 and 6600 rpm with the pedal down have fuel: clutch out = byte 0')
    say('R4', all(c['rpm'] >= 6660 for c in new_c if c['mph'] >= 5), f'20.12 and later, moving: {len([c for c in new_c if c["mph"] >= 5])} cuts, at {sorted(round(c["rpm"]) for c in new_c if c["mph"] >= 5)} rpm (limit 6700); {F[1]} rows with the clutch in over 4780 rpm keep their fuel')
    hi = [(c['f'], r, m) for c in old_c for r, m in c['low'] if r < 4600 and m > 24.36]
    rel = [c for c in old_c if c['back'][0] < 6680 and c['mph'] > 5]
    say('R5', all(c['back'][1] < 24.9 for c in rel), f'fuel back after {len(rel)} moving cuts: MAP at most {max(c["back"][1] for c in rel):.1f} psi absolute (rule: under 24.36); rows under 4600 rpm that stay without fuel with MAP over 24.36: {hi}')
    free = [c for c in old_c if c['mph'] > 5 and c['n'] <= 4 and c['back'][2] > 8 and c['back'][0] < 4800 and c['rpm'] < 4900]
    late = [c for c in rel if c not in free]
    say('R6', len(free) > 15 and all(4300 < c['back'][0] < 4760 for c in free), f'free-revving at the flat-foot limit ({len(free)} short cuts, pedal still down): fuel back at {min(c["back"][0] for c in free):.0f} to {max(c["back"][0] for c in free):.0f} rpm (rule: under 4680; one row is about 0.04 s)')
    over = [c for c in rel if c['back'][0] >= 4760]
    say('R7', len(over) <= 5, f'back above 4760 rpm: {[(c["f"], round(c["back"][0])) for c in over]}: only possible if the clutch is out again, so that 6700 counts; the other {len(late) - len(over)} long ones end lower, pedal at return {sorted(round(c["back"][2]) for c in late if c not in over)}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
