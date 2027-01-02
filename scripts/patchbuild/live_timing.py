#!/usr/bin/env python3
"""Build the live timing bin (docs/plans/live-timing.md) on top of 20.19g.

    python3 scripts/patchbuild/live_timing.py            # writes out/live-timing/*.bin
    python3 scripts/patchbuild/live_timing.py --list     # print the assembled listing
    python3 scripts/patchbuild/live_timing.py --gates    # build, then run every flash-safety gate

What it does: 306 one-byte timing CHANGES in spare RAM, one for each cell of the base timing maps, are added to all four
base timing maps while the engine runs.  The laptop writes them (scripts/liveview/live_timing.py).  The spare RAM is zeroed
at every start, so every start is the flashed tune.  With the switch off the ECU gives exactly what 20.19g gives.

One hook: the base timing routine 0x04004A takes the address of the table lookup from one literal, 0x04035C, and calls it
four times per pass, always 0x0AE31C first.  The literal now points at LIVE.

The limits are in the ROM, so no laptop mistake and no stray byte in RAM can pass them.
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_asm as A  # noqa: E402
import rom_checksum as CK  # noqa: E402

BASE = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19g.bin')
BASE_SHA = '2434179d4b430fdbfdb5d1d8148d39a18c71be839d4d46badf201cd74489a87b'
OUT = os.path.join(REPO, 'out', 'live-timing')
NAME = 'AE5L600L 20.19g + live timing TEST.bin'

# Dean's to change: degrees the live change may add or take away
LIMIT_UP, LIMIT_DOWN = 2, -10

CTRL = 0xFFFFB9F0         # +0 switch word, +4 the change used in the last pass (float), +8 version word
TABLE = 0xFFFFBA00        # 18 rpm rows x 17 load columns, int8, 0.3515625 degrees per step
SWITCH_ON = 0x4C54A55A    # anything else = off
VERSION = 0x4C540000 | (LIMIT_UP & 255) << 8 | LIMIT_DOWN & 255      # 'LT', then the two limits
LOOKUP, LITERAL = 0x0BE8E4, 0x04035C
FIRST, RECORDS = 0x0AE31C, (0x0AE31C, 0x0AE354, 0x0AE338, 0x0AE370)
BODY_AT = 0x0F1400        # leaves 0x0F1060.. to the valet build

SRC = r'''
; in: r4 = map record, fr4 = load, fr5 = rpm.  out: fr0 = degrees.  Same contract as 0x0BE8E4.
LIVE:       sts.l   pr,@-r15
            mov.l   @(P_FIRST),r0
            cmp/eq  r0,r4
            bf      L_MAP
; --- first map of the pass: work out the change once
            add     #-12,r15
            mov.l   r4,@(8,r15)
            mov     r15,r1
            fmov.s  fr5,@r1
            add     #4,r1
            fmov.s  fr4,@r1
            mov.l   @(P_CTRL),r5
            mov.l   @(P_VER),r0
            mov.l   r0,@(8,r5)
            fldi0   fr0
            mov.l   @r5,r0
            mov.l   @(P_ON),r1
            cmp/eq  r1,r0
            bf      L_STORE             ; off: change = 0
            mov.l   @(P_LOOKUP),r0
            mov.l   @(P_REC),r4
            jsr     @r0
            nop
            bsr     LIMIT
            nop
L_STORE:    mov.l   @(P_USED),r5
            fmov.s  fr0,@r5
            fmov.s  @r15,fr5
            add     #4,r15
            fmov.s  @r15,fr4
            mov.l   @(4,r15),r4
            add     #8,r15
; --- the map itself, then the change
L_MAP:      mov.l   @(P_LOOKUP),r0
            jsr     @r0
            nop
            mov.l   @(P_USED),r5
            fmov    fr0,fr4
            fmov.s  @r5,fr0
            fldi0   fr6
            fcmp/eq fr6,fr0
            bt      L_SAME              ; 0: the map's own value, bit for bit
            bsr     LIMIT               ; again, in case the number in RAM was damaged since
            nop
            fadd    fr0,fr4
L_SAME:     lds.l   @r15+,pr
            rts
            fmov    fr4,fr0

; fr0 = fr0 held between the two limits; not a number -> the lower limit
LIMIT:      mova    @(C_DOWN),r0
            fmov.s  @r0,fr6
            mova    @(C_UP),r0
            fmov.s  @r0,fr7
            fcmp/gt fr6,fr0             ; T = value > lower
            bt      M_UP
            fmov    fr6,fr0
M_UP:       fcmp/gt fr0,fr7             ; T = upper > value
            bt      M_OK
            fmov    fr7,fr0
M_OK:       rts
            nop
            .align  4
P_FIRST:    .long   {FIRST}
P_CTRL:     .long   {CTRL}
P_USED:     .long   {USED}
P_VER:      .long   {VERSION}
P_ON:       .long   {SWITCH_ON}
P_LOOKUP:   .long   {LOOKUP}
P_REC:      .long   {REC}
C_DOWN:     .float  {DOWN}
C_UP:       .float  {UP}
'''


def assemble(base):
    """The code, and after it the record of the change table: the axes of the base maps, int8 cells in RAM, no offset."""
    f = dict(FIRST=hex(FIRST), CTRL=hex(CTRL), USED=hex(CTRL + 4), VERSION=hex(VERSION), SWITCH_ON=hex(SWITCH_ON), LOOKUP=hex(LOOKUP),
             DOWN=float(LIMIT_DOWN), UP=float(LIMIT_UP))
    rec = A.assemble(SRC.format(REC='0x0F1400', **f), BODY_AT).end
    body = A.assemble(SRC.format(REC=hex(rec), **f), BODY_AT)
    assert body.end == rec and rec % 4 == 0
    new = bytearray(base[FIRST:FIRST + 28])
    struct.pack_into('>I', new, 12, TABLE)
    new[16] = 0x0C
    struct.pack_into('>f', new, 24, 0.0)
    return body, rec, bytes(new)


def build(base):
    if hashlib.sha256(base).hexdigest() != BASE_SHA:
        raise SystemExit('the base is not the 20.19g this was written for')
    body, rec, new = assemble(base)
    rom, end = bytearray(base), rec + len(new)
    at = lambda r, i, n: base[(p := struct.unpack_from('>I', base, r + i)[0]):p + 4 * n]      # noqa: E731
    axes = {(at(r, 4, 17), at(r, 8, 18), base[r:r + 4], base[r + 16:r + 28]) for r in RECORDS}
    if len(axes) != 1 or struct.unpack_from('>HH', base, FIRST) != (17, 18) or base[FIRST + 20:FIRST + 24] != bytes.fromhex('3EB40000'):
        raise SystemExit('the four base timing maps no longer have the same axes and scale')
    if rom[body.origin:end] != b'\xff' * (end - body.origin) or struct.unpack_from('>I', rom, LITERAL)[0] != LOOKUP:
        raise SystemExit('unexpected bytes where the patch goes')
    rom[body.origin:body.end], rom[rec:end] = body.bytes, new
    struct.pack_into('>I', rom, LITERAL, body.labels['LIVE'])
    return CK.fix(bytes(rom)), body, rec


def gates(path):
    """Gates 1-5 (lint), 2 (checksum), 6 (claims), 8 (emulation)."""
    spec = os.path.join(REPO, 'docs', 'patch-specs', 'live_timing.json')
    j = json.load(open(spec))
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
        json.dump({'rom': j['claims'], 'ram': j['ram']}, f)
    rc = 0
    for name, cmd in (('lint 1-5', ['scripts/patch_lint.py', spec, BASE, path]),
                      ('checksum', ['scripts/rom_checksum.py', '--quiet', path]),
                      ('claims 6', ['scripts/rom_allocation.py', '--check-claims', f.name]),
                      ('emulation 8', ['scripts/patch_emulate.py', 'live_timing', path])):
        p = subprocess.run([sys.executable] + cmd, cwd=REPO, capture_output=True, text=True)
        rc |= p.returncode != 0
        print(f'  {"FAIL" if p.returncode else "pass"}  {name}')
        if p.returncode:
            print('      ' + '\n      '.join((p.stdout + p.stderr).split('\n')[-25:]))
    os.unlink(f.name)
    print('a gate failed' if rc else 'all gates pass')
    return 1 if rc else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--gates', action='store_true')
    a = ap.parse_args()
    rom, body, rec = build(open(BASE, 'rb').read())
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, NAME)
    open(path, 'wb').write(rom)
    print(f'{os.path.relpath(path, REPO)}\n  sha256 {hashlib.sha256(rom).hexdigest()}\n  code 0x{body.origin:06X}-0x{body.end - 1:06X}, record 0x{rec:06X}, '
          f'limits {LIMIT_DOWN:+d} to {LIMIT_UP:+d} degrees')
    if a.list:
        for pc, enc, txt in body.listing:
            print(f'   {pc:06X} {enc:>8s}  {txt}')
    return gates(path) if a.gates else 0


if __name__ == '__main__':
    sys.exit(main())
