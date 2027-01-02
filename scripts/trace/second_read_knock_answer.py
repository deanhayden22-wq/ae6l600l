#!/usr/bin/env python3
"""Row 703, second reading of items 114, 243, 473, 577: what one knock does.  Models of FBKC (0x04438C), FLKC (0x0463BA), IAM (0x045BFE) and the arming of the
table wipe (0x045DF8), written from the bytes, beside the ROM code in five bins (K1..K4); then every FBKC and FLKC step in the car's logs (L1..L4).
Logs are not in the repo (~/personal/ae6l600l/logs).  About half a minute."""
import collections, csv, glob, os, random, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as T, desc_types as DT, emu_editor_limits as M
LOGS = os.environ.get('ROM_LOGS', os.path.expanduser('~/personal/ae6l600l/logs')) + '/'
BINS = ('stock', '20.11', '20.19c', '20.19e', '20.19g'); A = lambda a: 0xFFFF0000 | a
OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
fl = lambda r, a: struct.unpack_from('>f', r, a)[0]
u16 = lambda r, a: struct.unpack_from('>H', r, a)[0]
clip = lambda v, lo, hi: min(max(v, lo), hi)
near = lambda a, b: abs(a - b) < 2e-4


class Box:
    def __init__(s, name): s.r = M.ROMS[name]; s.e = T.Emu(s.r); [s.e.stub(q, r0=0) for q in (0x317C, 0x3190)]
    def f(s, a, v=None):
        if v is None: return struct.unpack('>f', struct.pack('>I', s.e.read_u32(A(a))))[0]
        s.e.ram_f32(A(a), v)
    def b(s, a, v=None):
        if v is None: return s.e.read_u8(A(a))
        s.e.ram_u8(A(a), v)
    def w(s, a, v=None):
        if v is None: return s.e.read_u16(A(a))
        s.e.ram_u16(A(a), v)
    def rec(s, a, v): s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})          # the ROM's own guarded write


def hyst(x, on_under, off_from, old): return 1 if x < on_under else 0 if x >= off_from else old


def fbkc(x, rnd):
    """returns None or a text of the difference"""
    r = x.r; c = lambda a: fl(r, a); load, rpm = rnd.uniform(.5, 2.5), rnd.choice((900., 1150., 3000., 6050., 6200., 6450.))
    v = rnd.choice((0., -.2, -1.4, -5., -11., -11.8)); hold = v if rnd.random() < .5 else -2.
    knock, high, pull, gate, run, learn, win, miss, rich, n = (rnd.choice(t) for t in ((0, 1), (0, 0, 0, 1), (0, 1), (0, 1), (1, 1, 1, 0), (0, 1), (0, 1), (0, 0, 0, 1), (0, 0, 0, 1), (0, 69, 70, 125, 300)))
    cut, side, blend, d2, old = (rnd.choice(t) for t in ((0, 0, 0, 1), (0, 0, 1), (1., 1., 1., 0.), (0, 0, 0, 1), (0, 1)))
    e = x.e; e.stub(0x1CF22, r0=cut); e.stub(0x2F8FE, r0=side)
    x.f(0x63F8, load); x.f(0x6624, rpm); x.f(0x81F0, v); x.f(0x81FC, hold); x.b(0x81BA, knock); x.b(0x81BB, high); x.b(0x7BE2, pull); x.b(0x8234, gate); x.b(0x970E, miss); x.b(0x9718, d2)
    x.f(0x7F10, blend); x.f(0x653C, 2.5 if rich else 1.); x.b(0x7E76, 0); x.b(0x3244, learn); x.b(0x8278, win); x.b(0x822D, 0); x.b(0x822C, 0); x.b(0x8237, 0); was = rnd.choice((0, 1)); x.b(0x8233, was); x.w(0x8224, n)
    for a in (0x824A, 0x824B, 0x824C): x.b(a, old)
    e.call(0x4438C); got = x.f(0x81F0), x.b(0x8233)
    low = hyst(load, c(0xD2DA4), c(0xD2DA8), old); up, hy = c(0xD2DB0), c(0xD2DB0) - c(0xD2DAC)
    over = x.b(0x824B); top = hyst(rpm, c(0xD2DB4), c(0xD2DB8), old); step = c(0xD2DCC); floor = -c(0xD2DC8); back = lambda q, s: min(q + s, 0.)
    if cut: w = 0., 1
    elif blend != 1. or low: w = back(v, c(0xD2DC0)), 1
    elif miss: w = c(0xD2DC4), 1
    elif d2: w = c(0xD2DD4), 1
    elif not top: w = hold * c(0xD2DD8), 1                       # above the top speed the last value is held
    else:
        g = gate and over
        if g and pull and high: w = max(v - c(0xD2DE4), floor), 1
        elif g and pull and knock: w = max(v - c(0xD2DDC), floor), 1
        else:
            act = 1 if rich or side else None; q = v; learn = 2 if side else learn          # test connector: 0x045F0A puts IAM learning on
            if not learn & 1 and win: q = back(q, c(0xD2DC0)); act = act or was + 2          # [8233] is left as it was
            if g:
                act = 1
                if high: q = max(q - c(0xD2DE8), floor)
                elif knock: q = max(q - step, floor)
                elif n >= u16(r, 0xD29DE): q = back(q, c(0xD2DD0))
            w = (q, act if act == 1 else act - 2) if act else (back(q, c(0xD2DC0)), 0)
    return None if near(w[0], got[0]) and w[1] == got[1] else (w, got, dict(load=load, rpm=rpm, v=v, knock=knock, high=high, pull=pull, gate=gate, miss=miss, rich=rich, n=n, learn=learn, win=win, old=old, blend=blend, over=over, top=top, hold=hold))


def flkc(x, rnd):
    r = x.r; c = lambda a: fl(r, a); cell = rnd.randrange(35); v = rnd.choice((0., -1., -5., -14.5, -15., .1)); iam = rnd.choice((1., .5, 0.)); kc = rnd.choice((2., 5., 8.))
    act, hot, cut, knock, mode, seen, same, n = (rnd.choice(t) for t in ((0, 0, 0, 1), (1, 1, 1, 0), (0, 0, 0, 1), (0, 1), (1, 1, 1, 2), (0, 1), (0, 1), (0, 89, 90, 125, 400)))
    x.rec(0x3248 + 8 * cell, v); x.rec(0x3234, iam); x.f(0x8258, kc); x.b(0x8233, act); x.b(0x829E, hot); x.b(0x7D18, cut); x.b(0x81BA, knock); x.b(0x81BB, 0); x.b(0x3244, mode); x.b(0x829C, seen)
    x.b(0x8298, cell); x.b(0x82AA, cell if same else (cell + 1) % 35); x.w(0x8294, n); x.b(0x82A1, 0); x.b(0x82A0, 0); x.b(0x970E, 0); x.b(0x829D, 0)
    x.e.call(0x463BA); got = x.f(0x3248 + 8 * cell); lim = lambda q: clip(q, c(0xD2F4C), c(0xD2F44)); w = v
    if not act and hot and not cut and mode & 1:
        if knock: w = lim(v - c(0xD2F50))
        elif seen and same and n >= u16(r, 0xD29EE): w = lim(min(v + c(0xD2F48), (1 - iam) * kc))
    return None if near(w, got) else (w, got, v, iam, kc, act, hot, cut, knock, mode, seen, same, n)


def iam(x, rnd):
    r = x.r; v = rnd.choice((1., .75, .5, .25, 0.)); s = rnd.choice((.25, .125, .0625)); knock, cut, learn, was, up = (rnd.choice(t) for t in ((0, 1), (0, 0, 0, 1), (1, 1, 1, 0), (0, 1), (0, 1))); rpm = rnd.choice((1000., 2500., 4000.)); n = rnd.randrange(0, 45)
    x.rec(0x3234, v); x.rec(0x323C, s); x.b(0x81BA, knock); x.b(0x7D18, cut); x.b(0x8278, learn); x.b(0x8279, was); x.b(0x827B, up); x.b(0x82A0, 0); x.b(0x970E, 0); x.b(0x8298, 3); x.f(0x6624, rpm); x.w(0x8274, n)
    x.e.call(0x45BFE); got = x.f(0x3234), x.f(0x323C); d = DT.read_table(r, 0xAE134); X, Y = d['axes']['x'], d['values']
    y = Y[-1] if rpm >= X[-1] else next(Y[i] + (Y[i + 1] - Y[i]) * (rpm - X[i]) / (X[i + 1] - X[i]) for i in range(len(X) - 1) if X[i] <= rpm < X[i + 1])
    w = v, s
    if learn and not cut:
        if knock: s = s / 2 if was and up else s; w = max(v - s, 0.), s
        elif n >= int(y): s = s / 2 if was and not up else s; w = min(v + s, 1.), s
    return None if near(w[0], got[0]) and near(w[1], got[1]) else (w, got, v, s, knock, cut, learn, was, up, rpm, n)


def arm(x, rnd):
    r = x.r; c = lambda a: fl(r, a); cell = rnd.choice((0., -2., -3.79, -3.81, -8., 2., 4.5)); kc = rnd.choice((3., 5., 9., 12.)); I = rnd.choice((0., .3, .34, .36, .5, 1.)); new, win, many = (rnd.choice(t) for t in ((0, 1, 1), (0, 1, 1), (0, 0, 1)))
    x.rec(0x3234, I); x.f(0x8258, kc); x.f(0x828C, cell); x.b(0x829D, new); x.b(0x8277, win); x.b(0x829F, many); x.b(0x3244, 1); x.e.call(0x45DF8); got = x.b(0x3244) & 3 == 2
    if cell < 0: big = cell <= kc * c(0xD2F08) and cell <= c(0xD2EF4)
    else: big = cell >= kc * c(0xD2F04) and cell >= c(0xD2EF0)
    w = bool(new and win and kc >= c(0xD2EEC) and big and (I >= c(0xD2EF8) or cell >= 0)) or bool(many and c(0xD2EFC) <= I <= c(0xD2F00))
    return None if w == got else (w, got, cell, kc, I, new, win, many)


def fuzz(a):
    name, f, n = a; rnd = random.Random(703); x = Box(name); bad = [d for d in (globals()[f](x, rnd) for _ in range(n)) if d]; return name, f, n, len(bad), bad[:2]


def steps(f):
    R = []; out = []; top = [-99., -99.]; iams = collections.Counter()
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = tuple(float(q[k]) for k in ('time', 'FBKC', 'FLKC', 'RPM', 'IAM'))
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for a, b in zip(R, R[1:]):
        if 0 < b[0] - a[0] < .5:
            if b[1] - a[1] < -.3 or b[2] - a[2] < -.9: out.append((f[len(LOGS):], b[0], round(b[1] - a[1], 2), round(b[2] - a[2], 2), b[1], b[3]))
        iams[b[4]] += 1
    return out, iams, len(R)


if __name__ == '__main__':
    fs = sorted(glob.glob(LOGS + '*/log*.csv')); names = dict(fbkc='0x04438C, FBKC', flkc='0x0463BA, FLKC cell', iam='0x045BFE, IAM and its step', arm='0x045DF8, arming of the wipe')
    with Pool(10) as p:
        z = p.map_async(fuzz, [(b, f, 1500) for f in names for b in BINS], 1); S = p.map(steps, fs, 1); Z = z.get()
    for i, f in enumerate(names):
        q = [x for x in Z if x[1] == f]; say(f'K{i + 1}', not any(x[3] for x in q), names[f] + ': ' + ', '.join(f'{x[0]} {x[3]} of {x[2]} differ' for x in q)); [print('   ', d) for x in q[:1] for d in x[4]]
    E = [e for o, *_ in S for e in o]; fb = [e for e in E if e[2] < -.3]; c = collections.Counter(e[2] for e in fb)
    print('logs', len(fs), 'rows', sum(n for *_, n in S))
    say('L1', c[-1.4] > .98 * len(fb), f'FBKC steps down in the logs: {dict(c)}')
    d = [e for e in fb if e[2] == -.6]; say('L2', d and all(abs(e[4] + 11.8) < .01 for e in d), f'the steps of 0.6 end at {sorted(set(e[4] for e in d))}: the floor of -11.8')
    fk = [e for e in E if e[3] < -.9 and abs(e[3] + 1) < .05]; both = [e for e in E if e[2] < -.3 and e[3] < -.9]; say('L3', not both, f'{len(fb)} FBKC steps, {len(fk)} FLKC steps of 1.0, in the same row: {len(both)}')
    I = sum((i for _, i, _ in S), collections.Counter()); say('L4', I[1.] > .9999 * sum(I.values()), f'IAM in {sum(I.values())} rows: {dict(I)}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
