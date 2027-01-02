#!/usr/bin/env python3
"""Check the live timing build and its laptop program (docs/plans/live-timing.md) in the emulator, without a car.  About 40 seconds.

    python3 scripts/trace/emu_live_timing.py [T1 T2 ...]

  T1  switch off (with any other bytes in the table), or switch on with all zeros: everything the timing routine writes is the same as in
      20.19g, bit for bit, and the patch itself writes only its own 8 bytes
  T2  any bytes at all in the whole spare block: no base timing map moves by more than the limits, up or down
  T3  a write cut off at any point: the cells are old or new, never something else, and the change stays inside the limits
  T4  a restart: after the spare block is zeroed the next pass is 20.19g again.  A damaged switch word is off
  T5  how far it reaches: pedal pressed, the final base timing moves by the change; pedal released at idle speed, -2 degrees does not
      reach the engine at all, because the ECU uses its own idle timing there
  T6  the bin differs from 20.19g only in the literal, the new code and the checksum; cost in instructions and stack
  T7  the laptop program against the ECU's own serial code and timing routine: set, area, all, limits, compare, off
  T8  the laptop program waits for the engine; it refuses a ROM without the patch, a moving car, a bad command; it notices a restart and a lost write
  T9  every frame it sends is on the cable program's own list, so the bridge does not have to be built again (needs mono and mcs)
"""
import contextlib, io, os, random, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_ram_test as R                     # noqa: E402  (also puts the stack where the chip has it)
import sh2e_emu as E, patch_emulate as P     # noqa: E402,E401
import importlib.util                        # noqa: E402


def load(name, *path):                       # the build script and the laptop program have the same file name
    s = importlib.util.spec_from_file_location(name, os.path.join(REPO, 'scripts', *path)); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


B, LT = load('live_timing_build', 'patchbuild', 'live_timing.py'), load('live_timing_laptop', 'liveview', 'live_timing.py')

BASE = open(B.BASE, 'rb').read(); NEW, BODY, REC = B.build(BASE); report = R.K.report
A = lambda a: 0xFFFF0000 | a & 0xFFFF
OURS = set(range(A(0xB9F4), A(0xB9FC))); SPARE = range(A(0xB740), A(0xBF00))


def state(r):
    k = r.choice((0.0, 0.0, 1.0, r.random()))
    return dict(load=r.choice((r.uniform(.1, 4.5), .27, 4.0)), rpm=r.choice((r.uniform(0, 7800), 0., 7000.)), cruise=r.choice((0., 1., r.random())), k=k, idle=r.uniform(-5, 25), flag=r.choice((0, 1, 2, 3, 255)), last=r.uniform(-10, 40))


def run(rom, s, mem=None, e=None):
    e = e or E.Emu(rom); P.live_timing_inputs(e, s['load'], s['rpm'], s['cruise'])
    for a, v in ((0x7F10, s['k']), (0x7F18, s['idle']), (0x7F3C, s['last'])): e.ram_f32(A(a), v)
    e.ram_u8(A(0x8075), s['flag']); e.ram_u8(A(0x65C5), s['flag'] & 1)
    for a, v in (mem or {}).items(): e.ram_u8(a, v)
    e.writes.clear(); e.call(0x04004A); return e


def snap(e): return {a: e.read_u8(a) for a in e.writes}


def t1():
    r = random.Random(1); bad = []; extra = set()
    for i in range(400):
        s = state(r); m = {a: 0 for a in SPARE}
        if i % 2: m.update({a: r.randrange(256) for a in range(A(0xBA00), A(0xBB40))}); w = r.choice((0, 1, B.SWITCH_ON ^ 1 << r.randrange(32), r.getrandbits(32) & ~1)); on = 0
        else: w = B.SWITCH_ON; on = 1
        m.update({A(0xB9F0) + j: b for j, b in enumerate(struct.pack('>I', w))})
        a, b = snap(run(BASE, s)), snap(run(NEW, s, m)); extra |= set(b) - set(a)
        if a != {k: v for k, v in b.items() if k not in OURS}: bad.append((s, on))
    report('T1', not bad and extra == OURS, f'400 states, {len(bad)} different; written besides what 20.19g writes: {min(extra):08X}..{max(extra):08X}')


def maps(e, rom, load, rpm): return [(e.call(B.LOOKUP if rom is BASE else BODY.labels['LIVE'], regs={4: q}, fregs={4: load, 5: rpm}), e.fr(0))[1] for q in B.RECORDS]


def t2():
    r = random.Random(2); lo = hi = 0.; n = 0
    for i in range(400):
        m = {a: r.randrange(256) for a in SPARE}; kind = i % 4
        if kind: m.update({A(0xB9F0) + j: b for j, b in enumerate(struct.pack('>I', B.SWITCH_ON))})
        e = E.Emu(NEW); [e.ram_u8(a, v) for a, v in m.items()]; load, rpm = r.uniform(.1, 4.5), r.uniform(0, 7800); base = maps(E.Emu(BASE), BASE, load, rpm)
        first = maps(e, NEW, load, rpm)
        e.ram_u32(A(0xB9F4), r.choice((0x7FC00000, 0x7F800000, 0xFF800000, 0x7F7FFFFF, 0xFF7FFFFF, 0x80000000, r.getrandbits(32)))); e2 = e           # damaged between two maps of one pass
        late = [(e2.call(BODY.labels['LIVE'], regs={4: q}, fregs={4: load, 5: rpm}), e2.fr(0))[1] for q in B.RECORDS[1:]]
        d = [x - y for x, y in zip(first + late, base + base[1:])]; lo, hi, n = min(lo, *d), max(hi, *d), n + len(d)
        if any(x != x for x in d): lo = -999.
    report('T2', -10.001 <= lo < -9.9 and 1.99 < hi <= 2.001, f'{n} map values with random bytes everywhere: change from {lo:.3f} to {hi:.3f} degrees')


def t3():
    R.G = NEW; r = random.Random(3); ok = True; rows = []
    for k in (1, 5, 9, 30, 61, 90, 125, 131):
        s = R.Line(); old, new = bytes(r.randrange(256) for _ in range(128)), bytes(r.randrange(256) for _ in range(128))
        s.ask(R.B0(0xFFBA00, old)); s.ask(R.B0(0xFFB9F0, LT.ON)); s.ask(R.B0(0xFFBA00, new), stop=k); m = s.mem(0xFFBA00, 128); c = sum(x == y for x, y in zip(m, new))
        ok &= all(m[i] in (old[i], new[i]) for i in range(128)); load, rpm = r.uniform(.3, 4), r.uniform(800, 3000)
        d = [x - y for x, y in zip(maps(s.e, NEW, load, rpm), maps(E.Emu(BASE), BASE, load, rpm))]; ok &= all(-10.001 <= x <= 2.001 for x in d); rows.append(c)
    s = R.Line(); s.ask(R.B0(0xFFB9F0, LT.ON), stop=1); half = s.mem(0xFFB9F0, 4); s.tick(300); s.ask(R.B0(0xFFB9F0, LT.ON)); full = s.mem(0xFFB9F0, 4)
    report('T3', ok and rows[0] < 5 and rows[-1] == 128 and rows == sorted(rows) and half == bytes(4) and full == LT.ON, f'new cells stored when the line is cut, out of 128: {rows}; switch word cut: {half.hex()}')


def t4():
    r = random.Random(4); ok = True; s = state(r); s['k'] = 1.
    m = {a: 0xFC for a in range(A(0xBA00), A(0xBB32))}; m.update({A(0xB9F0) + j: b for j, b in enumerate(LT.ON)}); e = run(NEW, s, m); moved = e.read_f32(A(0xB9F4))
    for a in SPARE: e.ram_u8(a, 0)
    ok &= {k: v for k, v in snap(run(NEW, s, e=e)).items() if k not in OURS} == snap(run(BASE, s)) and e.read_f32(A(0xB9F4)) == 0
    for bit in range(32): e = run(NEW, s, {**m, **{A(0xB9F0) + j: b for j, b in enumerate(struct.pack('>I', B.SWITCH_ON ^ 1 << bit))}}); ok &= e.read_f32(A(0xB9F4)) == 0
    report('T4', ok and moved == -1.40625, f'{moved} degrees before the restart, 0 after; all 32 one-bit errors in the switch word read as off')


def t5():
    r = random.Random(5); m = {a: 0xFA for a in range(A(0xBA00), A(0xBB32))}; m.update({A(0xB9F0) + j: b for j, b in enumerate(LT.ON)}); w = -6 * .3515625; d = {0: [], 1: []}
    for i in range(160):
        s = state(r); s.update(k=float(i % 2), last=0., flag=0)
        if not i % 2: s.update(load=r.uniform(.2, .5), rpm=r.uniform(650, 1000), idle=11.99)
        d[i % 2].append(run(NEW, s, m).read_f32(A(0x7F0C)) - run(BASE, s).read_f32(A(0x7F0C)))
    press, idle = sum(abs(x - w) < .002 for x in d[1]), sum(x == 0 for x in d[0]); report('T5', press == idle == 80, f'pedal pressed: {press} of 80 states move by {w:.2f}; idling: {idle} of 80 do not move')


def t6():
    d = [i for i in range(len(BASE)) if BASE[i] != NEW[i]]; ck = [i for i in d if not (0x04035C <= i < 0x040360 or 0x0F1400 <= i < 0x0F14B4)]
    low = []; cost = []
    for rom, sw in ((BASE, 0), (NEW, 0), (NEW, B.SWITCH_ON)):
        e = E.Emu(rom); lo = [1 << 33]; w = e.write
        def wr(a, n, v): lo[0] = min(lo[0], e.R[15]); w(a, n, v)
        e.write = wr; run(rom, dict(load=1., rpm=2500., cruise=.5, k=1., idle=10., flag=0, last=0.), {A(0xB9F0) + j: b for j, b in enumerate(struct.pack('>I', sw))}, e); low.append(lo[0]); cost.append(e.steps)
    report('T6', len(ck) <= 8 and min(ck) >= 0x0FFB80 if ck else False, f'{len(d)} bytes differ, {len(ck)} of them outside the patch, at {min(ck):06X}..{max(ck):06X}; instructions per pass {cost}; stack deeper by {low[0] - min(low[1:])} bytes')


def t9():
    if not (R.shutil.which('mcs') and R.shutil.which('mono')): print('SKIP  T9  mono is not installed'); return
    fr = set(); u = Ecu(); ask = u.ask; u.ask = lambda f: (fr.add(f.hex()), ask(f))[1]
    talk(u, 'all -2', 'set 2600 0.6 1', 'area 800-2200 0.3-4 -1', 'set 7000 4 -3', 'compare', 'show', 'off'); u.can = False
    with R.tempfile.TemporaryDirectory() as t:
        exe = os.path.join(t, 'b.exe'); R.subprocess.run(['mcs', '-out:' + exe, os.path.join(REPO, 'scripts', 'liveview', 'j2534_bridge.cs')], check=True, capture_output=True)
        o = R.subprocess.run(['mono', exe], input=''.join(f'KCHECK {f}\n' for f in sorted(fr)) + 'QUIT\n', capture_output=True, text=True).stdout.split('\n')[:len(fr)]
    report('T9', len(fr) > 12 and o == ['OK'] * len(fr), f'{o.count("OK")} of {len(fr)} different K-line frames allowed by the bridge as it is')


class Ecu(R.Ecu):
    """The ECU of emu_ram_test, with the patched ROM's timing routine run after every message and the logged timing made from it."""
    def __init__(s, rom=NEW, **k):
        R.G = rom; super().__init__(rom=k.pop('kline', False)); s.rom_bytes = rom; s.s = dict(load=.32, rpm=2500., cruise=.5, k=1., idle=12., flag=0, last=0.); s.speed = 0.; s.noise = random.Random(7); s.passes()
    def passes(s):
        if s.s['rpm']: run(None, s.s, e=s.e)                  # the routine belongs to the crank task
        s.set_rpm(s.s['rpm'])
    def cmd(s, line):
        if line.split()[0] != 'REQ': return super().cmd(line)
        s.passes(); d = bytes.fromhex(line.split()[1])[2:]; o = b'\xE8'; s.put(0xFF65FC, struct.pack('>f', s.speed)); s.put(0xFF85D7, bytes([s.s['k'] == 0.]))
        for i in range(0, len(d), 3):
            a = int.from_bytes(d[i:i + 3], 'big'); o += bytes([int(128.5 + 2 * (s.e.read_f32(A(0x7F0C)) + s.noise.uniform(-1, 1)))]) if a == 0x11 else s.ram(a, 1)
        return 'RSP ' + o.hex()
    def ask(s, f): r = super().ask(f); s.passes(); return r


def talk(u, *lines, wait=lambda _: None):
    o = []; v = LT.Live(u, wait, o.append)
    try: v.connect()
    except RuntimeError as x: o.append('STOPPED ' + str(x)); return v, o
    for x in lines: x(u) if callable(x) else v.do(x)
    return v, o


def t7():
    u = Ecu(kline=True); v, o = talk(u, 'now', 'all -2'); tab = lambda u: [LT.signed(x) for x in u.ram(0xFFBA00, 306)]; ok = [tab(u) == [-6] * 306, abs(u.e.read_f32(A(0xB9F4)) + 2.109375) < 1e-6, u.ram(0xFFB9F0, 4) == LT.ON]
    u = Ecu(); v, o2 = talk(u, 'set 2610 0.6 -1.5'); t = tab(u); ok.append([i for i, x in enumerate(t) if x] == [5 * 17 + 2] and t[87] == -4)
    v.do('area 2200-3000 0.3-1.2 -2'); t = tab(u); ok.append(sum(x == -6 for x in t) == 3 * 4); v.do('all 9'); ok.append(set(tab(u)) == {5}); v.do('all -40'); ok.append(set(tab(u)) == {-28})
    v.do('all -2'); o3 = []; v.out = o3.append; v.do('compare'); ok.append(o3[-1].startswith('PASS') and u.ram(0xFFB9F0, 4) == LT.ON); v.do('show'); v.do('off'); ok.append(not any(u.ram(0xFFB740, 1984 - 0)[0xB0 * 4 - 0x10:0xB0 * 4 - 0xC]) and not any(tab(u)) and u.e.read_f32(A(0xB9F4)) == 0)
    st = u.stored; ok.append(st <= set(range(0xFFB9F0, 0xFFB9F4)) | set(range(0xFFBA00, 0xFFBB32)))
    report('T7', all(ok), f'{ok}'); print('\n'.join('      | ' + x for x in o + [o3[1]] + o3[-1:]))


def t8():
    out = {}; u = Ecu(BASE); out['other ROM'] = (talk(u)[1][-1], not u.stored); u = Ecu(); u.speed = 20.; out['moving'] = (talk(u, 'all -2')[1][-1], not u.stored)
    u = Ecu(); out['bad command'] = (talk(u, 'al -2', 'all x', 'set 1', 'area 1-2 3-4 -1', 'compare')[1][-1], not u.stored)
    u = Ecu(); v, o = talk(u, 'all -2', lambda u: u.put(0xFFB740, bytes(1984)), 'show'); out['restart'] = (next((x for x in o if 'restarted' in x), ''), not v.on)
    v, o = talk(u := Ecu(), 'all -2', lambda u: u.put(0xFFB740, bytes(1984)), 'set 2600 0.6 -1'); out['set after a restart'] = (o[-1], sum(map(bool, u.ram(0xFFBA00, 306))) == 1)
    u = Ecu(); u.fault = 'lost write'; out['lost write'] = (talk(u, 'all -2', 'set 2600 0.6 -1')[1][-1], talk(u, 'off')[1][-1].startswith('Off.'))
    u = Ecu(); v, o = talk(u, 'all -2'); u.s['k'] = 0.; v.out = o.append; v.do('now'); v.do('compare'); out['pedal released'] = (o[-2], 'hold the engine' in o[-1]); w, o = talk(u); out['program started again'] = (o[0], w.on and set(w.cells) == {250})
    u = Ecu(); u.put(0xFFB740, bytes(1984)); u.s['rpm'] = 0.; n = []; o = talk(u, 'all -2', wait=lambda _: (n.append(1), len(n) == 9 and u.s.update(rpm=780.)))[1]; out['started later'] = (o[0] + o[-1], len(n) < 12 and u.ram(0xFFB9F0, 4) == LT.ON)
    u = Ecu(BASE); u.s['rpm'] = 0.; u.passes(); out['never started'] = (talk(u)[1][-1], not u.stored)
    want = {'started later': 'ON', 'never started': 'not started', 'other ROM': 'does not run', 'moving': 'moving', 'bad command': 'Not done', 'restart': 'restarted', 'set after a restart': '1 cells', 'lost write': 'does not hold', 'pedal released': 'idle timing', 'program started again': 'ON from before'}
    report('T8', all(want[k] in t and g for k, (t, g) in out.items()), ', '.join(k for k in out)); [print(f'      | {k}: {t} {g}') for k, (t, g) in out.items() if not (want[k] in t and g)]


if __name__ == '__main__':
    for n in sys.argv[1:] or ('T1', 'T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'T8', 'T9'): globals()[n.lower()]()
    print('ALL PASS' if not R.K.FAILS else f'FAILED: {R.K.FAILS}'); sys.exit(1 if R.K.FAILS else 0)
