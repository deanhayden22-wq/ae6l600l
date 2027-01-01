"""Single numbers of the definition file, groups "Map Switching" and "Timing Blend" (corrections item 432):
each row of docs/definition-names-checked.md names the RAM cell the number is compared with; here that is checked
against the code (constant_uses), and three routines are run with the number just met and just missed."""
import re, sys
sys.path[:0] = ['scripts', 'scripts/mapping', 'scripts/trace']
import defs, constant_uses as CU
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
bad = 0
def ok(c, t):
    global bad
    print(('PASS ' if c else 'FAIL ') + t); bad += not c
doc = open('docs/definition-names-checked.md').read()
rows = re.findall(r'^\| `(0x0D2[0-9A-F]{3})` \| ([^|]+) \| [^|]+ \| ([^|]+) \| (yes|no) \|', doc, re.M)
names = {t.address: t.name for t in defs.load().tables if t.address and not t.axes and 'Map Switching' in (t.category or '')}
ok(sorted(int(a, 16) for a, *_ in rows) == sorted(names), f'{len(rows)} rows = every single number of the two groups')
ok(all(names[int(a, 16)].replace('Map Switching ', '').replace('Map Switch ', '').replace('Timing Blend ', '') == n for a, n, *_ in rows), 'names as in the definition file')
uses = CU.collect(0x3E000, 0x48000); n = 0
for a, _, what, _ in rows:
    m = re.match(r'`\[(\w{4})\]`', what)
    if m:
        t = ' '.join(v for k, v in uses.get(int(a, 16), {}).items() if k[2] == 'compare')
        n += 1
        if m[1] not in t: ok(False, f'{a} not compared with {m[1]}: {t[:80]}')
ok(n > 25, f'{n} compared cells agree with the code')
F = lambda e, c, v: e.write(0xFFFF0000 + c, 4, T.f2b(v))
for path in ('rom/ae5l600l.bin', 'rom/AE5L600L 20g rev 20.19c.bin', 'rom/AE5L600L 20g rev 20.19e.bin'):
    e = mk(open(path, 'rb').read()); b = path.split('/')[-1]
    def lift(rpm=3000., rise=12., cool=50., kmh=40., clutch=1, rel=1):
        e.steps = 0; F(e, 0x6624, rpm); F(e, 0x6634, rise); F(e, 0x6350, cool); F(e, 0x65FC, kmh)
        e.write(0xFFFF65D0, 1, clutch); e.write(0xFFFF64F5, 1, rel); e.write(0xFFFF65C5, 1, 1); e.write(0xFFFF7EEC, 1, 0); e.write(0xFFFF7F07, 1, 0)
        e.call(0x3EEB2); return e.read(0xFFFF7EEC, 1)
    ok(lift() == 1 and [lift(rise=9.9), lift(cool=-1.), lift(kmh=19.9), lift(clutch=0), lift(rel=0), lift(rpm=8001.)] == [0] * 6
       and lift(rise=10., cool=0., kmh=20., rpm=7900.) == 1, f'{b}: clutch-lift request needs rise 10, coolant 0, 20 km/h, rpm to 7900')
    def cap(gear, iat):
        e.steps = 0; F(e, 0x6364, iat); e.write(0xFFFF6810, 1, gear); e.write(0xFFFF5E74, 2, 0); e.write(0xFFFF65C5, 1, 1); F(e, 0x6350, 90.)
        e.write(0xFFFF7EEA, 1, 0); e.call(0x3EBD8); return T.b2f(e.read(0xFFFF7ED8, 4)), T.b2f(e.read(0xFFFF7ED4, 4)), e.read(0xFFFF7EEA, 1)
    r = [cap(g, i) for g in range(7) for i in (59., 61.)]
    ok(all(x[0] == 4000. and x[2] == 0 for x in r) and {x[1] for x in r[::2]} == {5.} and {x[1] for x in r[1::2]} == {0.}, f'{b}: pressure cap: 4000 rpm in every gear, 5 / 0 by intake air 60 C, never starts at 90 C')
print('ALL PASS' if not bad else f'{bad} FAIL'); sys.exit(bool(bad))
