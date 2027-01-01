"""Item 438 (plan row 248): old names in the older notes.  Text checks, no emulation.
  N1  every note's block is up to date and no replaced name stands next to its address in docs/
  N2  outside the block no note changed: each equals the version before this item
  N3  the names in the blocks are the settled ones for the cells that were misread most"""
import os, subprocess, sys
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'mapping')]
import old_names_in_notes as O


def main():
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text)
    now, old = O.names()
    late, count, same, total = [], 0, 0, 0
    for f in O.notes():
        t = open(f, encoding='utf-8', newline='').read()
        b = O.body(t)
        ps, cs = O.pairs(b, old), O.core(b)
        count += len(ps)
        if O.join(os.path.basename(f), O.block(ps, cs, now) if ps or cs else '', b) != t:
            late.append(os.path.basename(f))
        r = subprocess.run(['git', 'show', '4e0aabb:' + os.path.relpath(f, O.ROOT)], cwd=O.ROOT, capture_output=True)
        if r.returncode == 0:
            total += 1
            same += O.body(r.stdout.decode('utf-8')) == b
    d = O.docs(now, old, False)
    report('N1', not late and not d, f'{len(O.notes())} notes, {count} replaced names listed, blocks out of date: {late}; left in docs/: {d}')
    report('N2', total and same == total, f'{same} of {total} notes unchanged outside the block')
    want = {0x63F8: 'engine_load', 0x65FC: 'vehicle_speed_kmh', 0x620C: 'manifold_pressure', 0x6350: 'coolant_temp', 0x69F0: 'vapour_valve_share', 0x69FC: 'vapour_flow_share'}
    report('N3', all(now.get(0xFFFF0000 | a) == n for a, n in want.items()), 'settled names of six often misread cells: ' + ', '.join(want.values()))
    print('ALL PASS 3' if not bad else 'FAIL')


if __name__ == '__main__':
    main()
