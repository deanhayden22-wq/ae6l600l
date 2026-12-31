"""Item 451 (plan row 262): the axes of every defined table against the RAM cell that arrives at the lookup.
  A1  every addressed axis is measured, or is on the short list of tables that are not looked up with a RAM cell
  A2  the unit and conversion of the axis fit what the cell holds
  A3  the axis values lie in the range that the cell can have
  A4  the name of the axis fits the cell (definition_tables.WANT), or the value is worked out from it as listed"""
import os, re, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import defs, definition_tables as DT
F, P = '(x*1.8)+32', 'x*.01933677'
# what the cell holds -> (allowed unit pattern, allowed conversions, lowest and highest shown value that makes sense)
UNIT = {'coolant': ('F', {F}, -40, 260), 'intake air temp': ('F', {F}, -40, 260), 'engine speed': ('RPM', {'x'}, 0, 10000), 'map engine speed': ('RPM', {'x'}, 0, 10000),
        'load': ('g/rev', {'x'}, 0, 8), 'airflow': ('g/s', {'x'}, 0, 500), 'manifold pressure': ('psi', {P, '(x-760)*.01933677'}, -15, 45), 'boost error': ('psi', {P}, -15, 15),
        'manifold minus outside pressure': ('psi', {P}, -20, 30), 'outside pressure': ('psi', {P}, 5, 16), 'throttle plate': ('%', {'x/.84', 'x'}, 0, 120), 'plate change': ('%', {'x', 'x/.84'}, 0, 100),
        'pedal': ('%', {'x', 'x/.84'}, 0, 120), 'battery': ('volts', {'x'}, 0, 20), 'MAF voltage': ('volts', {'x'}, 0, 5), 'MAP voltage': ('volts', {'x'}, 0, 5), 'front sensor current': ('mA', {'x'}, -3, 3),
        'base pulse': ('ms', {'x*.001'}, 0, 40), 'intake air timing term': ('degrees', {'x'}, -20, 20), 'requested torque': ('raw|ratio', {'x'}, 0, 600), 'rpm change': ('RPM', {'x'}, -1000, 1000),
        'idle target': ('RPM', {'x'}, -1000, 2000)}
WORKED = {0xCD14C: 'larger of target boost and outside pressure, minus manifold pressure', 0xD7EE8: 'idle target minus engine speed', 0xD8084: 'idle target minus engine speed',
          0xF9004: 'requested torque / its base', 0xF9284: 'requested torque / its base', 0xF9504: 'requested torque / its base'}
UNREAD = {0xCD6E6: 'three tables side by side, picked by mode, not by load (item 433)', 0xD0244: 'never read', 0xD0404: 'never read', 0xD05C4: 'never read', 0xD39A8: 'pulse scale handled by hand (item 36)', 0xF9788: 'gear picks the row', 0xF98A0: 'gear picks the row',
          0xD9024: 'sensor voltage as an argument', 0xD8F34: 'sensor voltage as an argument', 0xD8E4C: 'sensor voltage as an argument'}


def main():
    ts = [t for t in defs.load().tables if t.address and t.axes and any(a.address for a in t.axes)]
    cells = DT.axis_cells(ts)
    n, no, b2, b3, b4 = 0, [], [], [], []
    for t in ts:
        for a in t.axes:
            if not a.address:
                continue
            c = next((c for nm, c in cells.get(t.address, []) if nm == a.name), None)
            if c is None:
                no.append((t.address, a.name))
                continue
            n += 1
            k = DT.NAME.get(c, '?')
            u, ex, lo, hi = UNIT.get(k, ('^$', (), 0, 0))
            v = a.read(DT.C)
            if not re.search(u, a.scaling.units) or a.scaling.toexpr not in ex:
                b2.append((hex(t.address), a.name, c, k, a.scaling.units, a.scaling.toexpr))
            if min(v) < lo or max(v) > hi:
                b3.append((hex(t.address), a.name, c, min(v), max(v)))
            if t.address not in WORKED and not re.search(DT.WANT.get(k, '^$'), a.name):
                b4.append((hex(t.address), a.name, c, k))
    r = [('A1', n > 150 and all(x in UNREAD for x, _ in no), f'{n} axes measured, {len(no)} without a cell; not explained {[(hex(x), y) for x, y in no if x not in UNREAD]}'), ('A2', not b2, b2), ('A3', not b3, b3), ('A4', not b4, b4)]
    for k, ok, t in r:
        print(k, 'PASS' if ok else 'FAIL', t or '')
    print('ALL PASS 4' if all(x[1] for x in r) else 'FAIL')
    return n, len(no)


if __name__ == '__main__':
    main()
