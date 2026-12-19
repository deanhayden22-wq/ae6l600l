#!/usr/bin/env python3
"""Census entries that the function above runs into, and the two unreferenced routines outside the census.

    python3 scripts/mapping/census_fallthrough.py            # checks, exit 0
    python3 scripts/mapping/census_fallthrough.py --note     # the boundary listing of every pair

Open-holes #11 thread 5, corrections item 141.  Reads disassembly/maps/function_census.json (fields
`fallen_into_from` / `falls_into`, summary `unreferenced_not_seeded`) and re-derives every pair from ROM bytes
with the canonical decoder, so the JSON is tested, not trusted.

A PAIR is (lower function, upper entry): the last instruction of the lower function before the upper entry is
not rts / rte / jmp / bra / braf, so execution continues into the upper entry.  Three kinds:

  prefix  the upper entry is also called from somewhere else: a real second entry.  The lower function ends by
          running it -- a tail call by adjacency.  Usually the lower function is a few instructions (a start-up
          entry that seeds state and falls into the periodic function, a guard, an argument set-up); twice it
          is a whole function (0x0731C4, 0x074C7E).
  twice   the only caller of the upper entry is the lower function itself: it calls the upper entry (bsr) and
          then falls into it with other arguments, so the body runs twice per call of the lower function.
  tail    nothing CALLS the upper entry.  It is reached by the fall-through and by a branch: census evidence
          `tailbra` (another function tail-branches into it -- a shared tail) or `tailjmp` whose only source
          is its own fall chain (a long jump inside one routine; the three pieces of the two giants
          0x091AA4 and 0x092F1A).
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(HERE, '..'))
from sh2e_disasm import decode          # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
CEN = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))
NCHECK = 0


def ok(cond, msg):
    global NCHECK
    NCHECK += 1
    if not cond:
        raise AssertionError(msg)


def w16(a):
    return struct.unpack_from('>H', ROM, a)[0]


def delayed(w):
    """rts, rte, jmp, jsr, braf, bsrf, bra, bsr, bt/s, bf/s: the next word is a delay slot."""
    return (w in (0x000B, 0x002B) or (w & 0xF0FF) in (0x402B, 0x400B, 0x0023, 0x0003)
            or (w >> 12) in (0xA, 0xB) or (w & 0xFF00) in (0x8D00, 0x8F00))


def uncond(w):
    """rts, rte, jmp, braf, bra: nothing continues after the delay slot."""
    return w in (0x000B, 0x002B) or (w & 0xF0FF) in (0x402B, 0x0023) or (w >> 12) == 0xA


def line(a):
    return f'{a:06X}: {w16(a):04X}  {decode(w16(a), a)[0]}'


def main():
    rows = CEN['functions']
    by = {int(f['entry'], 16): f for f in rows}
    ents = sorted(by)
    pairs = []
    for i, e in enumerate(ents):
        f = by[e]
        src = f.get('fallen_into_from')
        lower = ents[i - 1] if i else None
        # independent re-derivation from bytes: is the word before e the end of a non-terminating instruction?
        lo_end = int(by[lower]['end'], 16) if lower is not None else None
        contiguous = lo_end == e                      # the function above ends exactly at e (no pool between)
        derived = None
        if contiguous:
            if delayed(w16(e - 4)) and e - 4 >= lower:
                derived = None if uncond(w16(e - 4)) else e - 4
            elif not delayed(w16(e - 2)):
                derived = e - 2
        ok((int(src, 16) if src else None) == derived,
           f'{e:06X}: census says {src}, bytes say {derived and hex(derived)}')
        if src:
            ok(by[lower].get('falls_into') == f['entry'], f'{lower:06X} falls_into')
            callers = [int(x, 16) for x in f['callers']]
            root = lower                                   # first function of the fall chain e belongs to
            while by[root].get('fallen_into_from'):
                root = ents[ents.index(root) - 1]
            chain = {x for x in ents if root <= x <= e}
            if f['evidence'] in ('tailbra', 'ptr', 'orphan') or \
                    (f['evidence'] == 'tailjmp' and set(callers) <= chain):
                kind = 'tail'                               # reached by a branch or a jump, never called
            elif f['evidence'] == 'call' and callers == [lower]:
                kind = 'twice'
            else:
                kind = 'prefix'
            pairs.append((lower, e, int(src, 16), kind, f['evidence'], callers))
        else:
            ok(not f.get('fallen_into_from'), 'no source')
    n = {k: sum(1 for p in pairs if p[3] == k) for k in ('prefix', 'twice', 'tail')}
    ok(len(pairs) == 45 and n == {'prefix': 19, 'twice': 19, 'tail': 7}, f'pair counts {len(pairs)} {n}')
    ok(CEN['summary']['fallthrough_entries'] == {'call': 38, 'tailbra': 4, 'tailjmp': 3}, 'summary by evidence')
    ok(CEN['summary']['fallthrough_entries_nothing_calls'] == ['0x082ABE', '0x083A34', '0x0A98D8', '0x0A9AC0'],
       'the four entries nothing calls or jumps to')
    # 'twice': the lower function really does call the upper entry (a bsr whose target is the entry)
    for lower, e, _src, kind, _ev, _c in pairs:
        if kind == 'twice':
            hit = [a for a in range(lower, e, 2)
                   if (w16(a) >> 12) == 0xB and a + 4 + 2 * (((w16(a) & 0xFFF) ^ 0x800) - 0x800) == e]
            jsr = e in [struct.unpack_from('>I', ROM, ((a + 4) & ~3) + 4 * (w16(a) & 0xFF))[0]
                        for a in range(lower, e, 2) if (w16(a) >> 12) == 0xD]
            ok(hit or jsr, f'{lower:06X} does not call {e:06X}')
    # the two unreferenced routines
    un = CEN['summary']['unreferenced_not_seeded']
    ok(sorted(un) == ['0x002D10', '0x002DE4'] and un['0x002D10'][0] == 92 and un['0x002DE4'][0] == 109,
       f'unreferenced_not_seeded: {un}')
    for a in (0x002D10, 0x002DE4):
        ok(a not in by, f'{a:06X} must not be a census entry (emu_rtos_core.py relies on it)')
        pat = struct.pack('>I', a)
        ok(not [i for i in range(0, len(ROM) - 3, 2) if ROM[i:i + 4] == pat], f'a long {a:#x} exists in the image')
        for pc in range(max(0, a - 4100), min(len(ROM), a + 4100), 2):      # bsr / bra reach is +-4096
            x = w16(pc)
            if (x >> 12) in (0xA, 0xB) and pc + 4 + 2 * (((x & 0xFFF) ^ 0x800) - 0x800) == a:
                inside = any(lo <= pc < int(by[lo]['end'], 16) for lo in ents if lo <= pc < lo + 0x4000
                             and lo <= pc < int(by[lo]['end'], 16))
                ok(not inside, f'reached code at {pc:06X} branches to {a:06X}')
    for tgt in (0x002D08, 0x002D0C):                                         # the two pool longs nothing loads
        loads = [pc for pc in range(tgt - 1024, tgt, 2)
                 if (w16(pc) >> 12) == 0xD and ((pc + 4) & ~3) + 4 * (w16(pc) & 0xFF) == tgt]
        ok(not loads, f'{tgt:06X} is loaded at {loads}')

    if '--note' in sys.argv:
        for kind in ('prefix', 'twice', 'tail'):
            print(f'---- {kind}: {n[kind]} pairs ----')
            for lower, e, src, k, ev, callers in pairs:
                if k != kind:
                    continue
                f = by[e]
                print(f'; lower function 0x{lower:06X} ({by[lower]["insns"]} instructions) falls into 0x{e:06X} '
                      f'({f["insns"]} instructions, census evidence {ev}, callers '
                      f'{", ".join(f"0x{c:06X}" for c in callers) or "none"})')
                for a in range(src, e + 2, 2):
                    print(line(a))
    print(f'census_fallthrough: {len(pairs)} pairs ({n["prefix"]} prefix, {n["twice"]} twice, {n["tail"]} tail), '
          f'2 unreferenced routines outside the census; {NCHECK:,} checks hold')


if __name__ == '__main__':
    main()
