#!/usr/bin/env python3
"""Build the valet-mode bin (docs/plans/valet-limiter.md) on top of 20.19g.

    python3 scripts/patchbuild/valet_mode.py            # writes out/valet-mode/*.bin
    python3 scripts/patchbuild/valet_mode.py --list     # print the assembled listing
    python3 scripts/patchbuild/valet_mode.py --gates    # build, then run every flash-safety gate

NOT TO BE FLASHED until scripts/liveview/keep_test.py has shown on the car that the kept RAM
survives an overnight key-off, and Dean says so.

What it does (Dean's choices of 2027-01-01 and 2027-01-02):
  * hold cruise CANCEL for 5 s at a standstill, ignition on: valet mode toggles on or off
  * valet on: the requested torque comes from the unused SI-DRIVE Intelligent pedal map, capped at 200
    and faded out from 3600 to 4400 rpm; below 5 mph the engine is cut at 3000 rpm instead of 4000
  * the setting is kept through key-off in battery-held RAM, as a word and its complement; anything
    else there (battery unplugged, a flash, garbage, half a write) means OFF
Valet off: every pass writes what stock writes, so the car runs as 20.19g.

Two hooks:
  TICK  replaces 0x015C14 (four byte clears) through its only literal, 0x0144F0.  8 ms task, so the
        hold is real time and works with the engine off.
  REV   the tail of the launch detour, 0x0F102E.  Only when launch control already adds its offset.
"""
import argparse
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_asm as A  # noqa: E402
import rom_checksum as CK  # noqa: E402

BASE = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19g.bin')
BASE_SHA = '2434179d4b430fdbfdb5d1d8148d39a18c71be839d4d46badf201cd74489a87b'
OUT = os.path.join(REPO, 'out', 'valet-mode')
NAME = 'AE5L600L 20.19g + valet mode TEST - do not flash yet.bin'

STATE = 0xFFFF3FD0        # kept: +0 setting word, +4 its complement
WORK = 0xFFFFB740         # zeroed at every start, see below
ON, OFF = 0x56A7E701, 0x0FF50FF5
BUTTON = 0xFFFF5FD6       # cruise CANCEL: stalk code 17 in the log of 2027-01-02 (logs/REVIEW_LOG.md)
IGNITION = 0xFFFF65BD     # 1 = key on (item 216)
SPEED = 0xFFFF65FC        # km/h
SELECTOR = 0xFFFF5DB5     # SI-DRIVE: 0 = Sport map (stock), 3 = Intelligent map
HOLD_CALLS = 625          # 5.0 s of 8 ms passes
PARKED_CUT = 3000.0       # rpm
CAP, FADE = 200.0, (3600.0, 4400.0)
MAP, MAP_RPM, MAP_ROWS, MAP_COLS, MAP_SCALE = 0x0F9EE0, 0x0F9E9C, 17, 15, 128

TICK_LITERAL = 0x0144F0   # was 0x00015C14
REV_HOOK = 0x0F102E       # was `fadd fr8,fr15` / `mov.l @(0x0F1044),r2`
BODY_AT = 0x0F1060

# WORK: +0 valet in force (1/0) | +1 armed: button seen released | +2 what the kept word says: 0 off, 1 on, 2 lost
#       +3 first pass done | +4..+5 hold counter, uint16
SRC = r'''
TICK:       sts.l   pr,@-r15
            mov.l   @(P_STATE),r4
            mov.l   @(P_WORK),r5
            mov.l   @(P_SPEED),r0
            fmov.s  @r0,fr4
            fldi1   fr5
            fcmp/gt fr4,fr5             ; T = 1.0 km/h > speed
            movt    r3                  ; r3 = standing still
; --- the button
            mov     #0,r7
            mov.l   @(P_IGN),r0
            mov.b   @r0,r0
            cmp/eq  #1,r0
            bf      T_DISARM            ; key off: the stalk wire may read as pressed
            mov.l   @(P_BTN),r0
            mov.b   @r0,r0
            cmp/eq  #1,r0
            bf      T_ARM               ; released
            tst     r3,r3
            bt      T_DISARM            ; pressed while moving: release it first
            mov.b   @(1,r5),r0
            cmp/eq  #1,r0
            bf      T_DISARM            ; held since the start or since the last toggle
            mov.w   @(4,r5),r0
            add     #1,r0
            mov.w   @(P_HOLD),r2
            cmp/ge  r2,r0               ; T = counter >= HOLD_CALLS
            bf/s    T_COUNT
            mov     r0,r7
            bsr     READ                ; r0 = 0 off, 1 on, 2 lost
            nop
            mov.l   @(P_ON),r2
            cmp/eq  #1,r0
            bf      T_WRITE
            mov.l   @(P_OFF),r2
T_WRITE:    not     r2,r1
            mov.l   r1,@(4,r4)          ; complement first: half a write reads as lost = off
            mov.l   r2,@r4
T_DISARM:   mov     #0,r0
            bra     T_SETARM
            mov     #0,r7
T_ARM:      mov     #1,r0
T_SETARM:   mov.b   r0,@(1,r5)
T_COUNT:    mov     r7,r0
            mov.w   r0,@(4,r5)
; --- what is in force
            bsr     READ
            nop
            mov.b   r0,@(2,r5)
            mov     r0,r1
            mov.b   @(3,r5),r0
            cmp/eq  #1,r0
            bf      T_TAKE              ; first pass after a start
            tst     r3,r3
            bt      T_SELECT            ; moving: keep what is in force
T_TAKE:     mov     r1,r0
            cmp/eq  #1,r0
            movt    r0
            mov.b   r0,@r5
            mov     #1,r0
            mov.b   r0,@(3,r5)
; --- the four bytes of 0x015C14
T_SELECT:   mov.b   @r5,r0
            mov.l   @(P_SEL),r1
            cmp/eq  #1,r0
            bf/s    T_BYTES
            mov     #0,r0
            mov     #3,r0
T_BYTES:    mov.b   r0,@r1
            mov     #0,r0
            mov.b   r0,@(1,r1)
            mov.b   r0,@(2,r1)
            mov.l   @(P_5D7D),r1
            lds.l   @r15+,pr
            rts
            mov.b   r0,@r1

READ:       mov.l   @r4,r1
            mov.l   @(4,r4),r2
            not     r2,r2
            cmp/eq  r1,r2
            bf      R_LOST
            mov.l   @(P_ON),r2
            cmp/eq  r1,r2
            bt      R_ON
            mov.l   @(P_OFF),r2
            cmp/eq  r1,r2
            bf      R_LOST
            rts
            mov     #0,r0
R_ON:       rts
            mov     #1,r0
R_LOST:     rts
            mov     #2,r0

; --- the launch detour's tail: fr15 = rpm, fr8 = launch offset (0 above 5 mph)
REV:        mov.l   @(P_WORK),r0
            mov.b   @r0,r0
            mov.l   @(P_CUT),r2
            cmp/eq  #1,r0
            bf      REV_ADD             ; valet off
            fldi0   fr6
            fcmp/gt fr6,fr8             ; T = launch offset > 0
            bf      REV_ADD             ; moving: no cut, the torque map does the work
            fmov.s  @r2,fr8             ; cut rpm
            mova    @(C_PARKED),r0
            fmov.s  @r0,fr6
            fsub    fr6,fr8             ; the offset that makes the cut come at PARKED_CUT
REV_ADD:    fadd    fr8,fr15
            mov.l   @(P_RET),r0
            jmp     @r0
            fmov.s  @r2,fr8
            .align  4
P_STATE:    .long   {STATE}
P_WORK:     .long   {WORK}
P_SPEED:    .long   {SPEED}
P_IGN:      .long   {IGNITION}
P_BTN:      .long   {BUTTON}
P_SEL:      .long   {SELECTOR}
P_5D7D:     .long   0xFFFF5D7D
P_ON:       .long   {ON}
P_OFF:      .long   {OFF}
P_CUT:      .long   0x000CC500
P_RET:      .long   0x0003B6B2
C_PARKED:   .float  {PARKED_CUT}
P_HOLD:     .word   {HOLD_CALLS}
'''


def assemble():
    names = ('STATE', 'WORK', 'SPEED', 'IGNITION', 'BUTTON', 'SELECTOR', 'ON', 'OFF', 'HOLD_CALLS')
    body = A.assemble(SRC.format(PARKED_CUT=PARKED_CUT, **{n: hex(globals()[n]) for n in names}), BODY_AT)
    hook = A.assemble(f'bra {body.labels["REV"]:#x}\nnop\n', REV_HOOK)
    return body, hook


def capped_map(rom):
    """{address: uint16} of the Intelligent pedal map under the cap"""
    out = {}
    for i in range(MAP_ROWS):
        rpm = struct.unpack_from('>f', rom, MAP_RPM + 4 * i)[0]
        lim = CAP if rpm <= FADE[0] else max(5.0, CAP * (FADE[1] - rpm) / (FADE[1] - FADE[0]))
        for j in range(MAP_COLS):
            a = MAP + 2 * (i * MAP_COLS + j)
            out[a] = min(struct.unpack_from('>H', rom, a)[0], int(lim * MAP_SCALE))
    return out


def build(base):
    if hashlib.sha256(base).hexdigest() != BASE_SHA:
        raise SystemExit('the base is not the 20.19g this was written for')
    body, hook = assemble()
    rom = bytearray(base)
    if rom[body.origin:body.end] != b'\xff' * len(body.bytes):
        raise SystemExit('the body range is not erased (0xFF) in the base')
    if struct.unpack_from('>I', rom, TICK_LITERAL)[0] != 0x015C14 or rom[REV_HOOK:REV_HOOK + 4] != bytes.fromhex('FF80D204'):
        raise SystemExit(f'unexpected bytes at a hook: {rom[REV_HOOK:REV_HOOK + 4].hex()}')
    rom[body.origin:body.end] = body.bytes
    rom[hook.origin:hook.end] = hook.bytes
    struct.pack_into('>I', rom, TICK_LITERAL, body.labels['TICK'])
    for a, v in capped_map(base).items():
        struct.pack_into('>H', rom, a, v)
    return CK.fix(bytes(rom)), body, hook


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--gates', action='store_true')
    a = ap.parse_args()
    rom, body, hook = build(open(BASE, 'rb').read())
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, NAME)
    open(path, 'wb').write(rom)
    print(f'{os.path.relpath(path, REPO)}\n  sha256 {hashlib.sha256(rom).hexdigest()}\n  body 0x{body.origin:06X}-0x{body.end - 1:06X} ({len(body.bytes)} B), '
          f'TICK 0x{body.labels["TICK"]:06X}, REV 0x{body.labels["REV"]:06X}')
    if a.list:
        for pc, enc, txt in hook.listing + body.listing:
            print(f'   {pc:06X} {enc:>8s}  {txt}')
    return gates(path) if a.gates else 0


def gates(path):
    """Gates 1-5 (lint), 2 (checksum), 6 (claims), 8 (emulation)."""
    import json
    import subprocess
    import tempfile
    spec = os.path.join(REPO, 'docs', 'patch-specs', 'valet_mode.json')
    j = json.load(open(spec))
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
        json.dump({'rom': j['claims'], 'ram': j['ram']}, f)
    py, rc = sys.executable, 0
    for name, cmd in (('lint 1-5', ['scripts/patch_lint.py', '--allow-table-edits', spec, BASE, path]),
                      ('checksum', ['scripts/rom_checksum.py', '--quiet', path]),
                      ('claims 6', ['scripts/rom_allocation.py', '--check-claims', f.name]),
                      ('emulation 8', ['scripts/patch_emulate.py', 'valet_mode', path])):
        p = subprocess.run([py] + cmd, cwd=REPO, capture_output=True, text=True)
        rc |= p.returncode != 0
        print(f'  {"FAIL" if p.returncode else "pass"}  {name}')
        if p.returncode:
            print('      ' + '\n      '.join((p.stdout + p.stderr).split('\n')[-25:]))
    os.unlink(f.name)
    print('a gate failed' if rc else 'all gates pass.  Still not to be flashed before the overnight key-off read and Dean\'s yes')
    return 1 if rc else 0


if __name__ == '__main__':
    sys.exit(main())
