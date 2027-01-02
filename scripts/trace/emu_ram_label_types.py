#!/usr/bin/env python3
"""Item 889 (plan row 689): does the type word of a RAM label fit the stores?  The forms come from scripts/trace/ram_forms.py (every routine run).
   T1 the map on file is the one a new run gives; T2 every label with a type word has the width and the pair form of its stores;
   T3 [7F64] is a byte switched at 600 and 700 rpm by 0x03FCA2"""
import json, os, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import ram_forms as F
import table_probe as TP
import sh2e_emu as EM
WORD = {0x9044, 0x40A8, 0x40AC, 0x5E58, 0x4486,                       # written byte by byte, or cleared together with a neighbour
        0x7D0A}                                                       # a 16-bit pattern; its usual value 0x00FF only looks like 0 with its inverse (item 1611)


def f64(rpm, before):
    got = set()
    for seed in range(60):
        m = TP.P(TP.C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(seed, 0x03FCA2)
        m.force = {0xFFFF6624: TP.T.f2b(rpm)}; m.write(0xFFFF7F64, 1, before); m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, 0x03FCA2; n = 0
        try:
            while m.pc != EM.RETURN_MAGIC and n < 4000:
                n += 1
                if m.pc in TP.OKCHK or m.pc in TP.STUB0: m.R[0], m.pc = 0, m.pr; continue
                m.step()
            got.add(m.out[0xFFFF7F64][1] & 255 if 0xFFFF7F64 in m.out else before)
        except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return got


if __name__ == '__main__':
    fo, new = F.load(), F.forms(); d = [f'{a:04X}' for a in set(fo) | set(new) if fo.get(a) != new.get(a)]
    print('FAIL ' if d else 'PASS ', f'T1  {len(fo)} cells on file, {len(d)} differ from a new run', d[:5])
    L = json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']; n = ok = group = 0; bad = []
    for r in L:
        a = int(r['address'], 16); c = a & 0xFFFF
        if r['kind'] != 'ram' or a >> 16 != 0xFFFF or c not in fo: continue
        t, f = F.told(r['comment']), fo[c][0]
        if not t or f not in F.NEED: continue
        n += 1; w, p = F.NEED[f]
        if (t[1], t[2]) == (w, p) or w == t[1] == 4 and not p: ok += 1
        elif c in WORD or t[2] and not p or (t[1], f) == (1, 'u16'): group += 1
        else: bad.append((r['address'], t[0][0], f))
    print('FAIL ' if bad else 'PASS ', f'T2  {n} labels with a type word: {ok} fit, {group} are cleared several at a time or byte by byte, {len(bad)} do not fit', bad[:5])
    lo, hi = (struct.unpack('>f', TP.C[a:a + 4])[0] for a in (0x0D2AF0, 0x0D2AEC)); q = {k: f64(*k) for k in ((590., 0), (650., 0), (650., 1), (710., 1))}
    b3 = not (q[(590., 0)] == {1} and q[(650., 0)] == {0} and q[(650., 1)] == {1} and q[(710., 1)] == {0})
    print('FAIL ' if b3 else 'PASS ', f'T3  [7F64]: limits {lo:g} / {hi:g} rpm;', q)
    good = not (d or bad or b3); print(f'\n{n} labels.', 'ALL PASS' if good else 'FAILED'); sys.exit(not good)
