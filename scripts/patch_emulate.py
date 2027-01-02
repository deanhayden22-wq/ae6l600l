#!/usr/bin/env python3
"""Flash-safety gate 8: run a patch in the SH-2E emulator over a grid and compare with an oracle.

    python3 scripts/patch_emulate.py --live            # every docs/patch-specs/*.json with an oracle
    python3 scripts/patch_emulate.py SPEC.json BIN     # one spec against one bin

An ORACLE is a Python function written from the patch's DOCUMENTED behaviour (its doc
and plan), never from the emulator or from its own code. It takes one grid point and
the ROM (for calibration DATA only) and returns the expected RAM outputs. The emulator
runs the real bytes; any disagreement is a FAIL. Oracles live in ORACLES below, keyed by
spec id, so that a new patch's plan must state its behaviour precisely enough to write one.

A run also fails if the code reads RAM the case did not set (a forgotten input), writes
RAM outside the spec's declared outputs, or the emulator raises (illegal instruction,
misaligned access, write to ROM, unmapped address, decoder disagreement).
"""
import argparse
import itertools
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import sh2e_emu as E  # noqa: E402


def f32(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def r32(x):
    return E.b2f(E.f2b(x))


# ------------------------------------------------------------------ launch control
# Written from docs/rev-limit-patch.md ("The injected code", "The three rev-limit pairs"):
#   flag == 1 :  speed < threshold  -> +LC delta (0xF1050), else +FFS delta (0xF1054)
#   flag != 1 :  speed > threshold  -> +0.0 (0xF1048),     else +LC delta
#   eff = rpm + offset (float32)
#   stage 1 (flag byte 0xFFFF7CB9): set if eff >= cut 0xCC500; else clear if eff < resume
#            0xCC504; else hold.  Pair 2 (0xCC508/0xCC50C) is dead: both paths use pair 1.
#   stage 2 (flag byte 0xFFFF7CBA): the same with 0xCC510 / 0xCC514, also on eff.
LAUNCH_GRID = {
    # 'thr' = the exact stored threshold (0x0F104C): the only speed where the two flag
    # branches differ (rev-limit-patch.md: "only the boundary at exactly 5 mph differs")
    'speed': [0.0, 5.0, 8.05, 'thr', 8.06, 30.0],
    'flag_65d0': [0, 1],
    'rpm': [3990.0, 3999.9, 4000.0, 4010.0, 6679.0, 6680.0, 6690.0, 6700.0, 6710.0],
    'prior': [0, 1],
    'path': ['A', 'B'],
}


def _speed(rom, p):
    return f32(rom, 0x0F104C) if p['speed'] == 'thr' else p['speed']


def launch_setup(emu, p):
    emu.ram_f32(0xFFFF6624, p['rpm'])          # fr15 rpm
    emu.ram_f32(0xFFFF65FC, _speed(emu.rom, p))  # fr14 vehicle speed (km/h)
    emu.ram_f32(0xFFFF620C, 100.0)             # fr12 manifold pressure (only gates byte +0)
    emu.ram_u8(0xFFFF65C0, 0)                  # r13
    emu.ram_u8(0xFFFF65D0, p['flag_65d0'])     # the patch's state flag
    emu.ram_u8(0xFFFF7CB8, 0)
    emu.ram_u8(0xFFFF7CB9, p['prior'])
    emu.ram_u8(0xFFFF7CBA, p['prior'])
    rb = emu.rom
    emu.ram_u8(int.from_bytes(rb[0x03B794:0x03B798], 'big'), 0)   # r14 source byte
    emu.stub(0x022CF4, r0=0)
    emu.stub(0x0299AC, r0=0)
    emu.stub(0x0299BC, r0=0)
    emu.stub(0x0BE608, r0=1 if p['path'] == 'A' else 0)          # nonzero -> pair A


def launch_oracle(rom, p):
    thr, spd = f32(rom, 0x0F104C), r32(_speed(rom, p))
    if p['flag_65d0'] == 1:
        off = f32(rom, 0x0F1050) if thr > spd else f32(rom, 0x0F1054)
    else:
        # 0x0F102A: mova @(0x0F1048) -- the "no offset" value is a ROM word, not a literal 0.0
        # (0.0 in every live bin; corrections item 108).
        off = f32(rom, 0x0F1048) if spd > thr else f32(rom, 0x0F1050)
    eff = r32(r32(p['rpm']) + r32(off))

    def stage(cut, res):
        if eff >= f32(rom, cut):
            return 1
        if eff < f32(rom, res):
            return 0
        return p['prior']
    return {0xFFFF7CB9: stage(0x0CC500, 0x0CC504), 0xFFFF7CBA: stage(0x0CC510, 0x0CC514)}


# ------------------------------------------------------------------ valet mode
# Written from docs/plans/valet-limiter.md (section "The build"), not from the patch source.
#   REV  : valet in force AND launch offset > 0 -> the cut comes at 3000 rpm; else exactly launch control.
#   TICK : valet_model() below is the whole rule, one step per 8 ms call.
V_STATE, V_WORK, V_ON, V_OFF, V_HOLD = 0xFFFF3FD0, 0xFFFFB740, 0x56A7E701, 0x0FF50FF5, 625
V_BTN, V_IGN, V_SPEED = 0xFFFF5FD6, 0xFFFF65BD, 0xFFFF65FC
V_STOCK4 = (0xFFFF5DB5, 0xFFFF5DB6, 0xFFFF5DB7, 0xFFFF5D7D)          # what 0x015C14 clears
V_GRID = dict(LAUNCH_GRID, rpm=[2979.0, 2980.0, 2990.0, 2999.9, 3000.0, 3999.9, 4000.0, 6690.0, 6700.0], mode=[0, 1, 2, 255])


def valet_setup(emu, p):
    launch_setup(emu, p)
    emu.ram_u8(V_WORK, p['mode'])


def valet_oracle(rom, p):
    thr, spd = f32(rom, 0x0F104C), r32(_speed(rom, p))
    if p['flag_65d0'] == 1:
        off = f32(rom, 0x0F1050) if thr > spd else f32(rom, 0x0F1054)
    else:
        off = f32(rom, 0x0F1048) if spd > thr else f32(rom, 0x0F1050)
    if p['mode'] != 1 or off <= 0:
        return dict(launch_oracle(rom, p))
    eff = r32(r32(p['rpm']) + r32(f32(rom, 0x0CC500) - 3000.0))

    def stage(cut, res):
        return 1 if eff >= f32(rom, cut) else 0 if eff < f32(rom, res) else p['prior']
    return {0xFFFF7CB9: stage(0x0CC500, 0x0CC504), 0xFFFF7CBA: stage(0x0CC510, 0x0CC514)}


def _u32(emu, a):
    return int.from_bytes(bytes(emu.read_u8(a + i) for i in range(4)), 'big')


def _put32(emu, a, v):
    for i, b in enumerate(v.to_bytes(4, 'big')):
        emu.ram_u8(a + i, b)


class ValetModel:
    def __init__(s, word, comp):
        s.word, s.comp, s.force, s.armed, s.count, s.first = word, comp, 0, 0, 0, True

    def says(s):
        good = s.word ^ s.comp == 0xFFFFFFFF
        return 1 if good and s.word == V_ON else 0 if good and s.word == V_OFF else 2

    def step(s, btn, ign, speed):
        still = speed < 1.0
        if not ign:
            s.armed = s.count = 0
        elif not btn:
            s.armed, s.count = 1, 0
        elif not still or not s.armed:
            s.armed = s.count = 0
        else:
            s.count += 1
            if s.count == V_HOLD:
                s.word = V_OFF if s.says() == 1 else V_ON
                s.comp, s.armed, s.count = s.word ^ 0xFFFFFFFF, 0, 0
        if s.first or still:
            s.force = int(s.says() == 1)
        s.first = False


def valet_sequences(rom):
    """TICK against the model over whole button histories, each from a fresh start. Returns failure strings."""
    import random
    tick = struct.unpack_from('>I', rom, 0x0144F0)[0]
    fails = []
    ok = lambda v: (v, v ^ 0xFFFFFFFF)
    H = V_HOLD

    def play(name, kept, script, want=None):
        emu, m = E.Emu(rom), ValetModel(*kept)
        _put32(emu, V_STATE, kept[0]); _put32(emu, V_STATE + 4, kept[1])
        for i in range(8):
            emu.ram_u8(V_WORK + i, 0)
        for a in V_STOCK4:
            emu.ram_u8(a, 0x55)
        n = 0
        for calls, btn, ign, speed in script:
            emu.ram_u8(V_BTN, btn); emu.ram_u8(V_IGN, ign); emu.ram_f32(V_SPEED, speed)
            for _ in range(calls):
                n += 1
                emu.call(tick)
                m.step(btn == 1, ign == 1, speed)
                got = (_u32(emu, V_STATE), _u32(emu, V_STATE + 4), [emu.read_u8(V_WORK + i) for i in range(4)],
                       emu.read_u8(V_WORK + 4) << 8 | emu.read_u8(V_WORK + 5), [emu.read_u8(a) for a in V_STOCK4])
                exp = (m.word, m.comp, [m.force, m.armed, m.says(), 1], m.count, [3 if m.force else 0, 0, 0, 0])
                if got != exp:
                    fails.append(f'{name}: call {n}: {got} expected {exp}'); return
        mine = {*range(V_STATE, V_STATE + 8), *range(V_WORK, V_WORK + 8), *V_STOCK4}
        stray = [hex(a) for a in sorted(emu.writes) if a not in mine]
        if stray:
            fails.append(f'{name}: stray writes {stray[:6]}')
        if emu.uninit_reads:
            fails.append(f'{name}: reads RAM nobody set {[hex(a) for a in emu.uninit_reads]}')
        if want is not None and m.force != want:
            fails.append(f'{name}: ends with valet {m.force}, wanted {want}')
    up, off, on = (3, 0, 1, 0.0), ok(V_OFF), ok(V_ON)
    play('4.99 s is not enough', off, [up, (H - 1, 1, 1, 0.0), up], 0)
    play('5.0 s turns it on, holding on does not turn it off', off, [up, (2 * H + 5, 1, 1, 0.0), up], 1)
    play('a second hold turns it off', off, [up, (H, 1, 1, 0.0), up, (H, 1, 1, 0.0), up], 0)
    play('first use after a flash', (0, 0), [up, (H, 1, 1, 0.0)], 1)
    play('moving', off, [(3, 0, 1, 30.0), (H + 9, 1, 1, 30.0)], 0)
    play('pressed moving, then stopped', off, [(3, 0, 1, 30.0), (9, 1, 1, 30.0), (H + 9, 1, 1, 0.0)], 0)
    play('rolls off during the hold', off, [up, (H - 5, 1, 1, 0.0), (1, 1, 1, 1.0), (H + 9, 1, 1, 0.0)], 0)
    play('held since the key went on (shorted wire)', on, [(H + 9, 1, 1, 0.0)], 1)
    play('key off with the wire at 0 V', on, [up, (H + 9, 1, 0, 0.0)], 1)
    play('key off during the hold, back on', on, [up, (H - 5, 1, 1, 0.0), (3, 1, 0, 0.0), (H + 9, 1, 1, 0.0)], 1)
    for name, k in {'zeros': (0, 0), 'ones': (0xFFFFFFFF, 0xFFFFFFFF), 'word without complement': (V_ON, 0), 'half a write to on': (V_OFF, V_ON ^ 0xFFFFFFFF),
                    'half a write to off': (V_ON, V_OFF ^ 0xFFFFFFFF), 'one bit': (V_ON ^ 1, V_ON ^ 0xFFFFFFFF), 'good complement, unknown word': ok(0x12345678)}.items():
        play(f'kept word {name}', k, [up], 0)
    play('kept on', on, [up], 1)
    play('kept on, first pass while rolling', on, [(3, 0, 1, 60.0)], 1)
    for seed in range(6):
        r = random.Random(seed)
        play(f'random {seed}', r.choice([on, off, (0, 0)]),
             [(r.choice([1, 2, 30, H - 1, H, H + 1]), r.choice([0, 1, 1, 1]), r.choice([0, 1, 1, 1, 1, 1]), r.choice([0.0, 0.0, 0.0, 0.999, 1.0, 50.0])) for _ in range(12)])
    # the word goes bad while driving: what is in force stays until the car stops
    emu = E.Emu(rom)
    _put32(emu, V_STATE, V_ON); _put32(emu, V_STATE + 4, V_ON ^ 0xFFFFFFFF)
    for i in range(8):
        emu.ram_u8(V_WORK + i, 0)
    emu.ram_u8(V_BTN, 0); emu.ram_u8(V_IGN, 1)
    seen = []
    for speed, word in ((0.0, V_ON), (50.0, V_ON), (50.0, 0), (0.0, 0)):
        emu.ram_f32(V_SPEED, speed); _put32(emu, V_STATE, word); emu.call(tick); seen.append(emu.read_u8(V_STOCK4[0]))
    if seen != [3, 3, 3, 0]:
        fails.append(f'mode while moving: {seen}, wanted [3, 3, 3, 0]')
    return fails


ORACLES = {
    'launch_control': dict(entry=0x03B668, stop_at={0x03D2FC}, grid=LAUNCH_GRID,
                           setup=launch_setup, oracle=launch_oracle,
                           outputs={0xFFFF7CB8, 0xFFFF7CB9, 0xFFFF7CBA}),
    'valet_mode': dict(entry=0x03B668, stop_at={0x03D2FC}, grid=V_GRID, setup=valet_setup, oracle=valet_oracle,
                       outputs={0xFFFF7CB8, 0xFFFF7CB9, 0xFFFF7CBA}, sequences=valet_sequences),
}


def run(spec_id, rom, verbose=False):
    o = ORACLES[spec_id]
    keys = list(o['grid'])
    fails, n, uninit, notes = [], 0, set(), set()
    for vals in itertools.product(*(o['grid'][k] for k in keys)):
        p = dict(zip(keys, vals))
        emu = E.Emu(rom)
        o['setup'](emu, p)
        try:
            emu.call(o['entry'], stop_at=o['stop_at'])
        except E.EmuError as e:
            fails.append(f'{p}: EmuError {e}'); continue
        n += 1
        want = o['oracle'](rom, p)
        for a, v in want.items():
            got = emu.read_u8(a)
            if got != v:
                fails.append(f'{p}: [{a:#010x}] = {got}, oracle says {v}')
        stray = sorted(a for a in emu.writes if a not in o['outputs'])
        if stray:
            fails.append(f'{p}: writes RAM outside declared outputs: {[hex(a) for a in stray[:6]]}')
        uninit |= emu.uninit_reads
        notes |= emu.notes
    if uninit:
        fails.append(f'reads RAM no case set: {sorted(hex(a) for a in uninit)}')
    if o.get('sequences'):
        try:
            fails += [f'sequence: {f}' for f in o['sequences'](rom)]
        except E.EmuError as e:
            fails.append(f'sequence: EmuError {e}')
    return n, fails, notes


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('args', nargs='*')
    ap.add_argument('--live', action='store_true')
    a = ap.parse_args()
    if a.live:
        cur = sorted(p for p in os.listdir(os.path.join(REPO, 'rom')) if p.startswith('AE5L600L 20g rev 20.19'))[-1]
        jobs = []
        for f in sorted(os.listdir(os.path.join(REPO, 'docs', 'patch-specs'))):
            if not f.endswith('.json'):
                continue
            s = json.load(open(os.path.join(REPO, 'docs', 'patch-specs', f)))
            if str(s.get('status', '')).upper().startswith('DRAFT'):
                print(f'== {s["id"]}: DRAFT, not on the car -- skipped here; run its build script with --gates')
                continue
            jobs.append((s['id'], os.path.join(REPO, 'rom', cur)))
    elif len(a.args) == 2:
        sid = a.args[0] if a.args[0] in ORACLES else json.load(open(a.args[0]))['id']
        jobs = [(sid, a.args[1])]
    else:
        ap.error('SPEC BIN, or --live')
    rc = 0
    for sid, path in jobs:
        if sid not in ORACLES:
            print(f'== {sid}: no oracle -- gate 8 NOT run (write one before this patch is changed)')
            continue
        n, fails, notes = run(sid, open(path, 'rb').read())
        print(f'== {sid} on {os.path.basename(path)}: {"FAIL" if fails else "pass"} ({n} grid points)')
        for f in fails[:20]:
            print('  FAIL ' + f)
        for x in sorted(notes):
            print('  note ' + x)
        rc |= bool(fails)
    return rc


if __name__ == '__main__':
    sys.exit(main())
