#!/usr/bin/env python3
"""Plan row 929, item 1127: what is every one of the 1,048,576 bytes of the ROM?  Read from the bytes of 20.19c, each byte gets the first class that fits:

  code          an instruction that control flow reaches (function_census.py, 5,095 functions)        pool       constants between the functions, read by a PC-relative load
  record        a table descriptor (1,095)                                                           table      cells and axes those records point at
  number        a single number some function loads by a known address                                defined    claimed by a definition only
  vectors       the two interrupt tables and the boot headers named below                            checksum   the table of sums at 0x0FFB80
  empty         0xFF in runs of 32 or more                                                           filler     up to 3 bytes of 0x00, 0xFF or nop between two claimed pieces
  block         behind an address that is used as a constant (array, list, text), up to the next claimed byte or the next used address
  pointed       an aligned word elsewhere in the ROM holds its address (lists of pointers, walked by a loop)
  in the notes  nothing of that, but a trace, an item or a label describes the address or the range it lies in (the fault tables 0x09A760.., texts, the boot part)
  unread        nothing of that: no loader found and not described
what_every_byte_is.py [--list] [--run]   --list prints the unread pieces; --run scrambles each of them in the running program and compares with an untouched copy"""
import bisect, collections, json, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import function_census as fc, desc_types as T
ROM = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); C = ROM; N = len(C); SIZE = {0: 1, 1: 2, 2: 4}
FUN = json.load(open('disassembly/maps/function_census.json'))['functions']


def one(e):
    """code bytes, pool words (address, size), numbers loaded (address, size), ROM addresses held as constants"""
    st = fc.reg_states(C, e, callee_saves=True); code, pool, num, ptr = set(), set(), set(), set()
    gb = {fc.single(s[(fc.u16(C, pc) >> 8) & 15]) for (pc, _), s in st.items() if fc.u16(C, pc) & 0xF0FF == 0x401E}; g = next(iter(gb)) if len(gb) == 1 else None
    for (pc, _), s in st.items():
        w = fc.u16(C, pc); o, n, m, l = w >> 12, (w >> 8) & 15, (w >> 4) & 15, w & 15; code.add(pc); v = lambda r: fc.single(s[r]); d = lambda b, x: None if b is None or x is None else (b + x) & 0xFFFFFFFF; a = None; z = 4
        if o == 9: pool.add((pc + 4 + (w & 255) * 2, 2)); continue
        if o == 13:
            p = (pc & ~3) + 4 + (w & 255) * 4; pool.add((p, 4)); x = fc.u32(C, p)
            if 0 < x < N: ptr.add(x)
            continue
        if o == 12 and n == 7: ptr.add((pc & ~3) + 4 + (w & 255) * 4)
        if o == 6 and l in (0, 1, 2, 4, 5, 6): a, z = v(m), SIZE[l & 3]
        elif o == 0 and l in (12, 13, 14): a, z = d(v(m), v(0)), SIZE[l - 12]
        elif o == 5: a = d(v(m), l * 4)
        elif o == 8 and n in (4, 5): a, z = d(v(m), l << (n - 4)), SIZE[n - 4]
        elif o == 12 and n in (4, 5, 6): a, z = d(g, (w & 255) << (n - 4)), SIZE[n - 4]
        elif o == 15 and l in (8, 9): a = v(m)
        elif o == 15 and l == 6: a = d(v(m), v(0))
        if a is not None and 0 <= a < N: num.add((a, z))
        if w & 0xFF == 0x0B and o == 4:
            for i in (4, 5, 6, 7):
                x = v(i)
                if x is not None and 0x400 <= x < N: ptr.add(x)
    return code, pool, num, ptr


def main():
    M = bytearray(N); K = ['unread', 'code', 'pool', 'record', 'table', 'number', 'defined', 'vectors', 'checksum', 'empty', 'filler', 'block', 'pointed', 'in the notes']; ix = {k: i for i, k in enumerate(K)}
    def mark(a, n, k):
        for x in range(max(a, 0), min(a + n, N)):
            if not M[x]: M[x] = ix[k]
    P, Q, U, R = set(), set(), set(), set()
    with get_context('fork').Pool(8) as p:
        for c, q, u, r in p.imap_unordered(one, [int(f['entry'], 16) for f in FUN], 16): P |= c; Q |= q; U |= u; R |= r
    for a in P: mark(a, 2, 'code')
    for a, n in Q: mark(a, n, 'pool')
    import table_triage as TT
    D = sorted(set(fc.descriptor_addresses(C))); bad = 0
    for a in D: mark(a, 28 if T.is_2d(C, a) else 20, 'record')
    for a in D:
        try: t = T.read_table(C, a)
        except Exception: bad += 1; continue
        two = T.is_2d(C, a); nx = fc.u16(C, a); ny = fc.u16(C, a + 2) if two else 1; w = T.width(T.typecode(C, a)) if hasattr(T, 'width') else {0: 4, 4: 1, 8: 2, 12: 1, 16: 2}[T.typecode(C, a)]
        b = 4; mark(fc.u32(C, a + b), nx * 4, 'table')
        if two: mark(fc.u32(C, a + 8), ny * 4, 'table'); mark(fc.u32(C, a + 12), nx * ny * w, 'table')
        else: mark(fc.u32(C, a + 8), nx * w, 'table')
    for a, n in U: mark(a, n, 'number')
    import defs
    I = lambda x: int(x, 16) if isinstance(x, str) else x
    for t in defs.load().tables:
        for x in (t, *(getattr(t, 'axes', None) or [])):
            a = getattr(x, 'address', None); n = getattr(x, 'byte_length', None)
            if a and n: mark(I(a), n, 'defined')
    mark(0, 0x400, 'vectors'); mark(0xFFB80, 0x480, 'checksum'); i = 0
    while i < N:
        if C[i] == 255 and not M[i]:
            j = i
            while j < N and C[j] == 255 and not M[j]: j += 1
            if j - i >= 32: mark(i, j - i, 'empty')
            i = j
        else: i += 1
    def gaps():
        i = 0
        while i < N:
            if M[i]: i += 1; continue
            j = i
            while j < N and not M[j]: j += 1
            yield i, j; i = j
    for i, j in list(gaps()):
        if j - i <= 3 and C[i:j].strip(b'\xff') in (b'',) or j - i <= 3 and C[i:j].strip(b'\0') in (b'', b'\x09'): mark(i, j - i, 'filler')
    S = sorted(R)
    for i, j in list(gaps()):
        k = bisect.bisect_left(S, i)
        if k < len(S) and S[k] < j: mark(S[k], j - S[k], 'block')
    W = {int.from_bytes(C[k:k + 4], 'big') for k in range(0, N, 4)}
    for i, j in list(gaps()):
        k = next((x for x in range(i, j) if x in W), None)
        if k is not None: mark(k, j - k, 'pointed')
    import glob, re
    L = {}
    for p in glob.glob('disassembly/analysis/*.txt') + glob.glob('docs/*.md') + ['docs/allocation.json', 'disassembly/maps/decoded_labels.json']:
        if 'verification-status' in p or 'raw' in p or 'every_byte' in p: continue
        for m in re.finditer(r'\b(?:0x)?(0?[0-9A-F]{5})\b(?:\s*(?:\.\.|-|\u2013|`\u2013`|to)+\s*`?(?:0x)?(0?[0-9A-F]{5})\b)?', open(p, errors='replace').read()):
            x = int(m[1], 16); y = int(m[2], 16) if m[2] else x
            if x < N and x <= y < x + 0x3000: L[x] = max(y, L.get(x, 0))
    O = sorted(L)
    for i, j in list(gaps()):
        for x in O[bisect.bisect_left(O, i - 0x3000):bisect.bisect_left(O, j)]:
            if L[x] >= i and (L[x] > x or x >= i): mark(i, j - i, 'in the notes'); break
    Z = collections.Counter(M); print('%d records, %d of them not read; ' % (len(D), bad) + '%d functions' % len(FUN))
    for k in K[1:] + ['unread']: print('   %-12s %9d bytes  %6.3f %%' % (k, Z[ix[k]], 100 * Z[ix[k]] / N))
    G = list(gaps()); import emu_editor_limits as EL; S0 = EL.ROMS['stock']
    print('\n%d unread pieces' % len(G) + ', %d of them not as in the stock file' % sum(S0[i:j] != C[i:j] for i, j in G))
    if '--list' in sys.argv:
        for i, j in G: print('  %05X..%05X %4d  %s' % (i, j - 1, j - i, C[i:min(j, i + 24)].hex()))
    if '--run' in sys.argv:
        import change_and_compare as X, emu_undefined_tables_lever as E, whole_car as V
        J = {'%05X' % i: E.poke([(i, bytes(x ^ 0x55 for x in C[i:j]))]) for i, j in G}; bad = 0
        for s in ('cruise', 'full pedal'):
            c = V.Car('20.19c', s, force={0x6354: 90.}); c.drive(4000); r = X.compare(c, J, 1500, workers=8); print('scrambled at %s, 1.5 s each: %d of %d move an output %s' % (s, len(r), len(J), r or ''))
        import emu_idle_whole_program as I
        c = I.Idle('20.19c', 900., start=20.); r = X.compare(c, J, 5000, workers=8, step=lambda c, ms, each: c.run(ms, each)); print('scrambled at the start at 20 C, 5 s each: %d of %d move an output %s' % (len(r), len(J), r or ''))


if __name__ == '__main__': main()
