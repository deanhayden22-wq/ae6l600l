#!/usr/bin/env python3
"""Rows 269/270: every small function outside the lock code that no trace listed is run, and what it does is written down in one line.

    python3 scripts/trace/emu_small_functions.py            checks
    python3 scripts/trace/emu_small_functions.py --list     one line per function
    python3 scripts/trace/emu_small_functions.py --json F   the same as data

A function is run twice, with every RAM byte 0x00.. and with a pattern; a call or jump out of the function is noted and answered with 0."""
import collections, json, os, re, sys
R_ = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(R_, 'scripts')]
import cell_names as N
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C
from sh2e_emu import EmuError, RETURN_MAGIC
J = lambda p: json.load(open(os.path.join(R_, 'disassembly', 'maps', p)))
FUN = J('function_census.json')['functions']
LAB = {int(r['address'], 16): r for r in J('decoded_labels.json')['records']}
TRACE = os.path.join(R_, 'disassembly', 'analysis', 'small_functions_trace.txt')


def chosen():
    """the functions of the trace: those it lists, or (before it exists) all unread small ones outside the lock code"""
    if os.path.exists(TRACE):
        want = {int(m, 16) for m in re.findall(r'^; function (0x[0-9A-F]{6})\.\.', open(TRACE).read(), re.M)}
        return [f for f in FUN if int(f['entry'], 16) in want]
    return [f for f in FUN if f['analysed_pct'] < 90 and not N.locked(int(f['entry'], 16)) and int(f['entry'], 16) != 0x57FA0]   # that one only leads into it


class Out(dict):
    def __init__(s, lo, hi, log): s.lo, s.hi, s.log, s.r4 = lo, hi, log, set()
    def __contains__(s, pc): return not s.lo <= pc < s.hi and pc < 0x100000
    def __getitem__(s, pc): return 0, None, lambda m: s.go(m, pc)
    def go(s, m, pc):
        s.log.append(pc); s.r4.add(m.R[4] & 0xFFFF)
        if m.pr == pc: m.pr = RETURN_MAGIC              # ran on past its last instruction: stop here


ONE = {}


def run(rom, f, seed, args=(3, 5, 7, 9)):
    lo, hi = int(f['entry'], 16), int(f['end'], 16); calls = []; rd = []; wr = []
    e = ONE.get(id(rom))
    if e is None: e = ONE[id(rom)] = T.machine(rom); e.r0w0 = (e.read, e.write)
    e.steps = 0; e.stubs = Out(lo, hi, calls); r0, w0 = e.r0w0; reg = {}
    pat = lambda a: ((a * 37 + 11) & 0x7F) if seed else 0
    def read(a, n):
        a &= 0xFFFFFFFF
        if a >= 0xFFFF0000 and a not in own and not 0xFFFFBE00 <= a < 0xFFFFC000:
            rd.append((a & 0xFFFF, n)); return int.from_bytes(bytes(pat(a + i) for i in range(n)), 'big') if (a, n) not in reg else reg[(a, n)]
        return r0(a, n)
    def write(a, n, v):
        a &= 0xFFFFFFFF
        if a >= 0xFFFF0000 and not 0xFFFFBE00 <= a < 0xFFFFC000: wr.append((a & 0xFFFF, n, v & (1 << 8 * n) - 1)); reg[(a, n)] = v & (1 << 8 * n) - 1; return
        return w0(a, n, v)
    own = set(); e.read, e.write = read, write
    try: e.call(lo, regs={4: args[0], 5: args[1], 6: args[2], 7: args[3], 0: 0x55}, max_steps=3000); err = None
    except EmuError as x: err = str(x)[:60]
    return dict(calls=calls, rd=rd, wr=wr, r0=e.R[0] & 0xFFFFFFFF, err=err, r4=e.stubs.r4)


name = lambda a: LAB.get(a, {}).get('name', f'0x{a:06X}' if a < 0x100000 else f'[{a & 0xFFFF:04X}]')
cell = lambda c, n: f'{ {1: "byte", 2: "word", 4: "long"}.get(n, n)} [{c:04X}]'


def line(f, a, b):
    if a['err'] or b['err']: return 'not run to its end: ' + (a['err'] or b['err'])
    p = []; both = lambda k: list(dict.fromkeys(a[k] + b[k]))
    if both('rd'): p.append('reads ' + ', '.join(cell(*x) for x in both('rd')))
    w = collections.OrderedDict()
    for k in (a, b):
        for c, n, v in k['wr']: w.setdefault((c, n), []).append(v)
    if w: p.append('writes ' + ', '.join(cell(*k) + (f' = {v[0]}' if len(set(v)) == 1 else '') for k, v in w.items()))
    go = both('calls'); irq = 0x2B8C in go                # an interrupt entry: 0x002B8C saves the registers, then the handler, then the common way out
    go = [x for x in go if x and not (irq and x == 0x2B8C)]
    if irq: p.append('interrupt entry: saves the registers')
    if go: p.append('goes to ' + ', '.join(f'0x{x:06X}' + (f' ({name(x)})' if x in LAB else '') for x in go))
    if not p: p.append('touches nothing')
    if a['calls']: return '; '.join(p)                    # r0 is then the answer of the function called, which was not run
    if a['r0'] != 0x55 or b['r0'] != 0x55: p.append(f'r0 = {a["r0"]}' if a['r0'] == b['r0'] else 'r0 follows what it read')
    return '; '.join(p)


def rows(rom):
    out = {}
    for f in chosen(): a, b = run(rom, f, 0), run(rom, f, 1); out[int(f['entry'], 16)] = (f, a, b, line(f, a, b))
    return out


def fits(n, a, b):
    """does the shape name agree with the run?  None = the name makes no checkable promise"""
    m = re.match(r'(get|getw|getl|get_s8|test|get2|set|set2|zero|put)_.*?([0-9A-F]{4})(_|$)', n)
    if n.startswith('empty'): return not (a['rd'] or a['wr'] or a['calls'])
    if n.startswith('ret0'): return a['r0'] == 0 and not a['wr']
    if n.startswith(('jmp_to_', 'thunk_', 'call_')):
        t = re.search(r'([0-9A-F]{6})', n); return None if not t else int(t[1], 16) in a['calls']
    if re.match(r'get_s8_FFFF|get[wl]?_FFFF|getw_|getl_', n) and (t := re.search(r'(?:FFFF)?([0-9A-F]{4})$', n)):
        return int(t[1], 16) in {c for c, _ in a['rd'] + b['rd']} and not a['wr']
    if re.match(r'set|zero|put', n) and (t := re.findall(r'(?:FFFF)?([0-9A-F]{4})(?=_|$)', n)):
        return int(t[0], 16) in {c for c, _, _ in a['wr'] + b['wr']} | a['r4']
    return None


if __name__ == '__main__':
    r = rows(C)
    if '--json' in sys.argv: json.dump({f'0x{a:06X}': v[3] for a, v in r.items()}, open(sys.argv[-1], 'w'), indent=0); sys.exit()
    if '--list' in sys.argv:
        for a, v in r.items(): print(f'0x{a:06X} {v[0]["insns"]:2d} {name(a):45s} {v[3]}')
        sys.exit()
    OK = []
    def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
    same = all(rom[int(v[0]['entry'], 16):int(v[0]['end'], 16)] == C[int(v[0]['entry'], 16):int(v[0]['end'], 16)] for rom in BINS.values() for v in r.values())
    bad = {f'0x{a:06X}': v[3] for a, v in r.items() if v[3].startswith('not run')}
    report('S1', same and len(r) >= 680, f'{len(r)} functions, {sum(v[0]["insns"] for v in r.values())} instructions, code the same in stock, 20.19c and 20.19e: {same}')
    report('S2', len(bad) < 40, f'run to the end: {len(r) - len(bad)}; not: {len(bad)}: {collections.Counter(re.sub("0x[0-9A-Fa-f]+", "..", v) for v in bad.values()).most_common(5)}')
    ch = {a: fits(name(a), v[1], v[2]) for a, v in r.items() if not v[3].startswith('not run')}; no = [f'0x{a:06X} {name(a)}: {r[a][3]}' for a, k in ch.items() if k is False]
    report('S3', not no, f'names that promise something checkable: {sum(k is not None for k in ch.values())}, all kept: {not no} {no[:12]}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
