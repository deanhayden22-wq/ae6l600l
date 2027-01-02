#!/usr/bin/env python3
"""Every number quoted beside a ROM address, against the ROMs (plan row 900).

    python3 scripts/trace/quoted_numbers.py            # the summary and the lines to read
    python3 scripts/trace/quoted_numbers.py --all      # also the lines that match

Reads docs/*.md, CLAUDE.md, the prose of disassembly/analysis/*.txt and the label comments of decoded_labels.json. Three ways of writing are read:
    `0x0CC504` = 6600      `0x0CC504` (6600 rpm)      6600 rpm (`0x0CC504`)
The number is compared with what the address holds as float32, uint16, int16, uint8 and int8, with the cells
of a table that starts there or whose record is there, and with the usual changes of unit. 20.19c first, then
every other bin. A line under NONE is a line to READ, not a proven error.
"""
import argparse, collections, glob, json, math, os, re, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.normpath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'scripts')); sys.path.insert(0, os.path.join(REPO, 'scripts', 'analysis'))
import defs                         # noqa: E402
import desc_types as T              # noqa: E402

ADDR = r'`?0x(0[A-F0-9]{5}|[A-F0-9]{5})`?'
NUM = r'([-−+]?\d[\d,]*(?:\.\d+)?)'
PATS = [re.compile(ADDR + r'\**\s*(?:=|:=|is|holds|:|,|\|)\s*\**' + NUM + r'(?![\dxA-Fa-f])'),
        re.compile(ADDR + r'\s*\(\**' + NUM + r'(?![\dxA-Fa-f])'),
        re.compile(r'(?<![\w.`\[])' + NUM + r'\**\s*(?:%|°C|°F|°|rpm|km/h|mph|s|ms|V|g/s|g/rev|psi|mmHg|firings|calls|passes|degrees|counts)?\s*\(' + ADDR + r'\)')]
UNITS = [('', lambda v: v), ('F', lambda v: v * 1.8 + 32), ('dF', lambda v: v * 1.8), ('%', lambda v: v * 100), ('mph', lambda v: v * .6213712),
         ('psi', lambda v: v / 51.7149), ('psig', lambda v: (v - 760) / 51.7149), ('afr', lambda v: 14.7 * v), ('afr/', lambda v: 14.7 / v),
         ('afr1+', lambda v: 14.7 / (1 + v)), ('deg8', lambda v: v * .3515625 - 20), ('V', lambda v: v * 5 / 65536), ('/256', lambda v: v / 256), ('/128', lambda v: v / 128),
         ('ms>s', lambda v: v / 1000), ('8ms', lambda v: v * .008), ('16ms', lambda v: v * .016), ('32ms', lambda v: v * .032),
         ('64ms', lambda v: v * .064), ('128ms', lambda v: v * .128), ('us', lambda v: v * 1000), ('neg', lambda v: -v), ('inv', lambda v: 1 / v)]


def raw(rom, a):
    out = []
    if a + 4 <= len(rom):
        f = struct.unpack_from('>f', rom, a)[0]
        if math.isfinite(f) and (f == 0 or 1e-7 < abs(f) < 1e9): out.append(f)
        out += struct.unpack_from('>H', rom, a) + struct.unpack_from('>h', rom, a) + struct.unpack_from('>I', rom, a)
    return out + [rom[a], struct.unpack_from('>b', rom, a)[0]]


def v_ok(rest):
    """False when the number counts something (cells, users, a row of a list, an item, a revision)."""
    return not re.match(r'\s*(?:x\b|×|bytes?|floats?|float32|uint|values|cells?|users?|instructions|insns|f32|u16|axis|entries|\.\d|\)?\s*=)', rest)


def close(claim, dec, v):
    try: return abs(v - claim) <= .5001 * 10 ** -dec + 2e-5 * abs(claim)
    except OverflowError: return False


def hit(rom, a, claim, dec, cells):
    """How the claim is met: 'raw', 'cell' or the unit change. Small whole numbers (0 to 9) must match without one:
    with twenty unit changes almost any address would give a 0 or a 2."""
    if any(close(claim, dec, v) for v in raw(rom, a)): return 'raw'
    cs = cells(rom, a)
    if any(close(claim, dec, v) for v in cs): return 'cell'
    if dec == 0 and abs(claim) < 10: return None
    for v in raw(rom, a):
        for u, f in UNITS[1:]:
            try:
                if close(claim, dec, f(v)): return u
            except ZeroDivisionError: pass
    for v in cs:
        for u, f in UNITS[1:8]:
            if v and close(claim, dec, f(v)): return 'cell ' + u
    return None


def flat(x):
    if isinstance(x, (list, tuple)):
        for y in x: yield from flat(y)
    elif isinstance(x, (int, float)): yield x


def texts():
    for f in sorted(glob.glob(os.path.join(REPO, 'docs', '*.md'))) + [os.path.join(REPO, 'CLAUDE.md')]:
        item = ''
        for n, l in enumerate(open(f, encoding='utf-8'), 1):
            m = re.match(r'## (\d+)\.', l)
            if m and f.endswith('corrections.md'): item = m.group(1)
            yield '%s:%d%s' % (os.path.relpath(f, REPO), n, ' item ' + item if item else ''), l.strip()
    for f in sorted(glob.glob(os.path.join(REPO, 'disassembly', 'analysis', '*.txt'))):
        for n, l in enumerate(open(f, encoding='utf-8', errors='replace'), 1):
            if not re.match(r'\s*;?\s*(pool )?0?x?[0-9A-F]{6}:', l): yield '%s:%d' % (os.path.basename(f), n), l.strip()
    for r in json.load(open(os.path.join(REPO, 'disassembly/maps/decoded_labels.json')))['records']:
        yield 'label %s %s' % (r['address'], r['name']), r['comment']


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--all', action='store_true'); ap.add_argument('--control', action='store_true', help='read 4 bytes further on: how many wrong addresses does this catch?'); ap.add_argument('--ctx', type=int, default=110); a = ap.parse_args()
    bins = {os.path.basename(p): open(p, 'rb').read() for p in glob.glob(os.path.join(REPO, 'rom', '*.bin'))}
    ref = next(k for k in bins if '20.19c' in k); order = [ref] + sorted(k for k in bins if k != ref)
    by = {t.address: t for t in defs.load().tables if isinstance(getattr(t, 'address', None), int)}
    memo = {}

    def cells(rom, addr):
        k = (id(rom), addr)
        if k not in memo:
            out = []
            if addr in by:
                try: out += list(flat(by[addr].read(rom)))
                except Exception: pass
            if 0xA0000 <= addr < 0xB0000 and not addr % 4:
                try: t = T.read_table(rom, addr); out += list(flat(t['values'])) + list(flat(list(t['axes'].values())))
                except Exception: pass
            memo[k] = out
        return memo[k]
    cnt, seen = collections.Counter(), set()
    for where, l in texts():
        for p, pat in enumerate(PATS):
            for m in pat.finditer(l):
                ad, nu = (m.group(1), m.group(2)) if p < 2 else (m.group(2), m.group(1))
                addr = int(ad, 16) + (4 if a.control else 0)
                if not (0xAA000 <= addr < 0xBA000 or 0xC0000 <= addr < 0xE0000) or not (v_ok(l[m.end():]) if p < 2 else True): continue
                txt = nu.replace('−', '-').replace(',', '').rstrip('.'); v = float(txt); dec = len(txt.split('.')[1]) if '.' in txt else 0
                if (where, addr, v) in seen: continue
                seen.add((where, addr, v))
                h = [(k, x) for k in order for x in [hit(bins[k], addr, v, dec, cells)] if x]
                st = 'NONE' if not h else ('ok' if h[0][0] == ref else 'OTHER')
                cnt[st] += 1
                if st != 'ok' or a.all:
                    r = raw(bins[ref], addr)
                    print('%-5s %s  0x%06X says %s, 20.19c: f=%s u16=%s u8=%s %s\n      ..%s..' % (st, where, addr, txt, '%.6g' % struct.unpack_from('>f', bins[ref], addr)[0],
                          struct.unpack_from('>H', bins[ref], addr)[0], bins[ref][addr], h[:2] if h else '', l[max(0, m.start() - a.ctx):m.end() + a.ctx]))
    if a.control: print('CONTROL: every address moved by 4 bytes')
    print('\n%d quoted numbers: %s' % (sum(cnt.values()), dict(cnt)))


if __name__ == '__main__': main()
