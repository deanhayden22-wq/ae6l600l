"""Item 450 (plan row 261): values outside the limits that the definitions declare.  Writes docs/editor-limits.md with --write.
  T1  every table and axis with an address and limits was read in the three ROMs
  T2  the page lists exactly the entries with a value outside its limits
  T3  no tune cell sits on a limit where stock was outside it (what a silent clamp would leave behind), in any rev on disk
  T4  tables with tune-edited cells outside the limits: the limits did not stop those edits
  T5  the proposed limits hold every value of every rev"""
import glob, os, sys
R_ = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
sys.path[:0] = [os.path.join(R_, 'scripts'), os.path.dirname(os.path.abspath(__file__))]
import defs
ROMS = {os.path.basename(p)[:-4].replace('AE5L600L 20g rev ', ''): open(p, 'rb').read() for p in sorted(glob.glob(os.path.join(R_, 'rom', '*.bin')))}
ROMS = {('stock' if k == 'ae5l600l' else k): v for k, v in ROMS.items()}
# proposed limits by scaling: wide enough for every value in every rev, narrow enough to catch a slip of the keyboard
NEW = {'EngineSpeed(RPM)1': (0, 12000), 'RPM': (-1000, 10000), 'LCRPM': (0, 20000), 'CoolantTemp(DegreesF)': (-40, 260), 'counterthreshold1': (0, 65535),
       'RequestedTorque(rawecuvalue)': (0, 500), 'BoostTarget(psirelativesealevel)': (-14.7, 25), 'TargetBoost(psirelative)': (-15, 25), 'psi': (-15, 15),
       'psipressureabsolute': (0, 45), 'psiabsolute': (-15, 45), 'Idle Stability': (-128, 128), 'negative_rawecuvalue': (-255, 255), 'rawecuvalue': (-255, 420),
       'CurrentFineCorrectionLearning(degreesofcorrection)': (-20, 8), 'degreesofcorrection': (-20, 8), 'ThrottlePlateOpeningAngle(%)': (0, 110),
       'EstimatedAir/FuelRatio1': (9, 15), 'FrontOxygenSensorCompensation': (0.5, 2), 'A/FLearning#1Limits(%)': (-60, 60), 'g/rev': (0, 10),
       'InjectorPulseWidthCompensation': (-100, 100)}


def flat(x):
    for v in x if isinstance(x, (list, tuple)) else [x]:
        if isinstance(v, (list, tuple)):
            yield from flat(v)
        else:
            yield v


def scan():
    d, out, n = defs.load(), [], 0
    for t in d.tables:
        for o, ax in [(t, '')] + [(a, a.name) for a in t.axes]:
            s = getattr(o, 'scaling', None)
            if not s or s.min is None or s.max is None or not getattr(o, 'address', None):
                continue
            try:
                v = {k: [x for x in flat(o.read(r)) if isinstance(x, (int, float))] for k, r in ROMS.items()}
            except Exception:
                continue
            if not v['stock']:
                continue
            n += 1
            e = max(.006, 1e-4 * abs(s.max), 1e-4 * abs(s.min))
            bad = lambda x: x < s.min - e or x > s.max + e
            lim = lambda x: min(abs(x - s.min), abs(x - s.max)) <= e
            c = [(k, a, b) for k, q in v.items() for a, b in zip(v['stock'], q) if bad(a) and lim(b)]
            ed = [(k, a, b) for k, q in v.items() for a, b in zip(v['stock'], q) if a != b and bad(b)]
            if any(bad(x) for q in v.values() for x in q):
                allv = [x for q in v.values() for x in q]
                out.append(dict(cat=t.category, name=t.name, ax=ax, addr=o.address, sc=s.name, lo=s.min, hi=s.max, vmin=min(allv), vmax=max(allv), clamp=c, edited=ed,
                                now=sum(bad(x) for x in v['20.19e']), n=len(v['stock'])))
    return n, out


def page(n, o):
    f = lambda x: f'{x:.10g}' if float(x).is_integer() else f'{x:.2f}'
    seen, rows = {}, []
    for h in sorted(o, key=lambda h: (h['ax'] != '', h['cat'], h['name'])):
        if h['addr'] in seen:
            seen[h['addr']]['more'] += 1
            continue
        h['more'] = 0
        seen[h['addr']] = h
        rows.append(h)
    L = ['# Tables whose declared limits are too narrow', '',
         f'{n} tables and axes with declared limits were read in every ROM on disk; {len(rows)} hold values outside them (item 450). Made by `scripts/trace/emu_editor_limits.py --write`.', '',
         '**No sign of damage.** In no rev does a cell sit on a limit where stock was outside it, which is what a silent clamp would leave.', '',
         f'**The limits did not stop earlier edits.** {len({h["addr"] for h in o if h["edited"]})} tables hold values that the tune itself put outside the limits, such as Target Boost 22.0 psi against a declared 19.34. '
         'Whether ECUFlash clamps when you type or use +/- on such a cell was not tried here. After an edit in one of these tables, read the cell once more before saving.', '',
         '**To fix it,** change the limits of the scaling in ECUFlash. A scaling is shared, so the new limits apply to every table that uses it. The proposal below holds every value of every rev.', '',
         '| Table | Address | Declared | Values in all revs | Proposed | Scaling |', '|---|---|---|---|---|---|']
    for h in rows:
        a = f' ({h["ax"]} axis{", and %d more tables" % h["more"] if h["more"] else ""})' if h['ax'] else ''
        e = ' **edited by the tune**' if h['edited'] else ''
        L.append(f'| {h["name"]}{a}{e} | `0x{h["addr"]:06X}` | {f(h["lo"])} to {f(h["hi"])} | {f(h["vmin"])} to {f(h["vmax"])} | {f(NEW[h["sc"]][0])} to {f(NEW[h["sc"]][1])} | {h["sc"]} |')
    return '\n'.join(L + ['', 'Some of these tables have a wrong unit or do nothing at all: `0x0D39A8` (item 36), and those in `tables-without-effect.md`.', ''])


if __name__ == '__main__':
    n, o = scan()
    P = os.path.join(R_, 'docs', 'editor-limits.md')
    if '--write' in sys.argv:
        open(P, 'w', encoding='utf-8').write(page(n, o))
    r = [('T1', n > 450, f'{n} tables and axes read in {len(ROMS)} ROMs'), ('T2', open(P, encoding='utf-8').read() == page(n, o), f'{len({h["addr"] for h in o})} addresses with values outside'),
         ('T3', not any(h['clamp'] for h in o), f'clamp traces {[(h["name"], h["clamp"][:2]) for h in o if h["clamp"]][:4]}'),
         ('T4', any(h['name'] == 'Target Boost_' and h['edited'] for h in o), f'{sorted({h["name"] for h in o if h["edited"]})}'),
         ('T5', all(h['sc'] in NEW and NEW[h['sc']][0] <= h['vmin'] and h['vmax'] <= NEW[h['sc']][1] for h in o), f'{[(h["name"], h["sc"], h["vmin"], h["vmax"]) for h in o if h["sc"] not in NEW or not NEW[h["sc"]][0] <= h["vmin"] <= h["vmax"] <= NEW[h["sc"]][1]][:8]}')]
    for k, ok, t in r:
        print(k, 'PASS' if ok else 'FAIL', t)
    print('ALL PASS 5' if all(x[1] for x in r) else 'FAIL')
