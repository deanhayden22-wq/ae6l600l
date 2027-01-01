#!/usr/bin/env python3
"""Row 191: which of the defined tables do the self-tests read at all, and can an edit there make one fail? Extends item 301 from the throttle and torque
maps to every table in the definition files."""
import sys, struct
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_torque_self_tests as Q
import defs, rom_checksum as rc
A, C = Q.A, Q.C
OK = []; SEEN = {}; NOW = ['']
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
_mk = Q.mk
def mk(img, fill=0.):
    e = _mk(img, fill); rd = e.read
    def read(a, s, *k):
        if 0xBF000 <= a < 0x100000: SEEN.setdefault(NOW[0], set()).update(range(a, a + s))
        return rd(a, s, *k)
    e.read = read; return e
Q.mk = mk
def tables():
    for x in defs.load().tables:
        for what, o in (('cells', x), ('x axis', x.x_axis), ('y axis', x.y_axis)):
            o = o() if callable(o) else o
            if o is not None and getattr(o, 'address', None):
                n = o.byte_length; n = n() if callable(n) else n
                if n: yield x.name, what, o.address, n
def hits(key): s = SEEN.get(key, set()); return [(n, w, a) for n, w, a, k in TAB if s & set(range(a, a + k))]
def run(key, fs, fill=0.):
    NOW[0] = key; e = mk(C, fill)
    for a in range(0x2000, 0xBF00): e.write(A(a), 1, 0)
    for x in (0x6BF0, 0x6BC4, 0x9ED90, 0x9EDEC): e.stub(x, r0=0)
    bad = []
    for f in fs:
        try: Q.call(e, f, regs={4: 0}, max_steps=10**6)
        except Exception as x: bad.append((hex(f), str(x)[:50]))
    return bad
KEYON = (0x4BEC, 0x983B4, 0x9845C, 0x11E4C, 0x128D8, 0x14274, 0x1429C, 0x18630, 0x1CA48, 0x2A7CC, 0x2EDE4, 0x3E2B0, 0x3E868, 0x4BF88, 0x4F194, 0x58A9C,
         0x593F0, 0x5AE9E, 0x5CE10, 0x5CF5C, 0x614F4, 0x1382C, 0x5F810, 0x60548)
if __name__ == '__main__':
    TAB = list(tables()); names = {n for n, *_ in TAB}
    NOW[0] = 'torque'; r = [Q.tests(C, f)[0] for f in (0., 1.)]; h = hits('torque')
    report('V1', r == [[], []] and {n.split(' (')[0] for n, *_ in h} == {'Target Throttle Plate Position Cruise', 'Target Throttle Plate Position Non-Cruise'},
           f'the 26 torque results read {len(SEEN["torque"])} bytes above 0x0BF000; of {len(names)} defined tables only {sorted({n for n, *_ in h})}')
    b = {k: run(k, f) for k, f in (('kept twice', [0x8641C]), ('processor', [0x7EF4A]), ('call count', [0x717EC]), ('throttle follows', [0xBBCF8, 0xBB400]), ('second chip', [0x4B50C, 0x4B5EC]))}
    q = {k: (len(SEEN.get(k, ())), hits(k)) for k in b}
    report('V2', not any(b.values()) and not any(v[1] for v in q.values()), f'other running tests: bytes read above 0x0BF000 and defined tables hit {q}, not run {b}')
    b = run('key-on', KEYON)
    b1 = [x for f in (0., 1.) for x in run('key-on', KEYON, f)]
    report('V3', not b and not b1 and not hits('key-on'), f'24 key-on checks of kept memory: {len(SEEN.get("key-on", ()))} bytes read above 0x0BF000, defined tables {hits("key-on")}')
    NOW[0] = 'edit'
    f = lambda *v: struct.pack('>%df' % len(v), *v); t = {}
    for m, ax in (('Cruise', 0xF8F84), ('Non-Cruise', 0xF9204)):
        for what, at, d in (('last two torque points equal', ax + 56, f(1., 1.)), ('all torque points equal', ax, f(*[1.] * 16)), ('last torque point 2.0', ax + 60, f(2.)),
                            ('last two rpm points equal', ax + 64 + 56, f(6800., 6800.)), ('last rpm point 9000', ax + 64 + 60, f(9000.))):
            t[m, what] = Q.tests(Q.put(C, at, d))[0]
    report('V4', not any(t.values()), f'odd axis edits of the two throttle maps: failing results {({k: v for k, v in t.items() if v}) or "none"} in {len(t)} trials')
    reg = [(x[2], x[3]) for x in rc.records(C)][1:]
    ins = sorted({n for n, w, a, k in TAB if any(lo <= a <= hi for lo, hi in reg)})
    report('V5', len(ins) > 0, f'{len(ins)} defined tables lie in the areas summed while driving (P0605 when the checksum was not fixed): {ins}')
    import json, os
    cen = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../disassembly/maps/function_census.json')))['functions']
    cen = {int(x['entry'], 16): x for x in (cen.values() if isinstance(cen, dict) else cen)}
    todo, done, lit = [0x8641C, 0x7EF4A, 0x717EC, 0xBBCF8, 0xBB400, 0x4B50C, 0x4B5EC], set(), set()
    while todo:
        a = todo.pop()
        if a in done or a not in cen or 0xBDB00 <= a < 0xBF000: continue
        done.add(a); lit |= {int(str(q), 16) for q in cen[a]['cal']}; todo += [int(str(q), 16) for q in cen[a]['callees']]
    st = sorted({(n, hex(q)) for q in lit for n, w, a, k in TAB if a <= q < a + k})
    report('V6', len(done) > 6 and not st, f'the same tests, whatever branch is taken: {len(done)} functions reachable by direct calls, {len(lit)} fixed addresses, defined tables among them {st}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
