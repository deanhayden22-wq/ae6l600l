"""Item 442 (plan row 252): statements in the tuning notes tested on the ROM (20.19c unless named).
  N1  open loop fuel: only the "KCA Alternate Mode" map is read, the other three are not
  N2  the knock detector runs at crank steps 0, 6, 12, 18 only, once each
  N3  torque limit A is 350 in gears 4..6 and changes requested torque; limit B does not
  N4  full pedal at 6400 rpm: 70 in 20.19c, 350 in 20.19e; 6450 and 6500 stay at 70 in both
  N5  5th gear timing: no effect with the tune's multiplier 0.0, an effect with 1.0
  N6  used speed [65FC] = [6600] without a fault, 10 km/h with a speed sensor or network fault
  N7  load-rise fuel: the two records in use point at rows 2 and 3 of the defined table
  N8  the cam coolant gate record is 60 at every rpm it is asked for
  N9  every note carries its table of outdated statements"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import defs, desc_types
import emu_tables_without_effect as W
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk


def main():
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text, flush=True)
    r = W.reads(C, 0x3606C, (0xCFD30, 0xD0244, 0xD0404, 0xD05C4), {})
    report('N1', r[0xCFD30] > 0 and not (r[0xD0244] or r[0xD0404] or r[0xD05C4]), f'states (of {W.N}) in which each map is read: {W.h(r)}')
    hits = []
    for step in range(24):
        e = mk(C); e.stub(0x43782, fn=lambda m, s=step: hits.append(s) or 0); e.stub(0x43B7C, r0=0)
        e.write(A(0x4308), 1, step // 6); e.call(0x43750, regs={4: step})
    report('N2', hits == [0, 6, 12, 18], f'detector called at crank step {hits}')
    d = defs.load(); la = d.get('Requested Torque Limit A (Per Gear/Engine Speed)')
    lim = {n: [max(x) for x in la.read(b)] for n, b in BINS.items()}
    x = {a: W.differs(C, 0xBCEA4, a, {}, (0x85B8,), {4: 0}) for a in (0xF9788, 0xF98A0)}
    report('N3', lim['20.19c'] == lim['20.19e'] == [500] * 3 + [350] * 3 and lim['stock'] == [500] * 6 and x[0xF9788] and not x[0xF98A0], f'limit A by gear {lim}; states changed by limit A / B: {list(x.values())} of 60')
    ped = next(t for t in d.tables if t.address == 0xF99E0)
    top = {n: [round(q[-1]) for q in ped.read(BINS[n])[-3:]] for n in ('20.19c', '20.19e')}
    report('N4', top == {'20.19c': [70, 70, 70], '20.19e': [350, 70, 70]}, f'full pedal at 6400 / 6450 / 6500 rpm: {top}')
    one = W.rset(C, x0D2D48=struct.pack('>f', 1.)); g = {0x80F8: 1, 0x80F9: 1, 0x65C0: 0, 0x971C: 0, 0x9704: 0, 0x63F8: 1.5, 0x6812: 5}
    v = W.differs(C, 0x4359C, 0xD5454, g, (0x80F0,)), W.differs(one, 0x4359C, 0xD5454, g, (0x80F0,))
    report('N5', v[0] == 0 < v[1], f'states changed by the 5th gear table: {v[0]} as tuned, {v[1]} with multiplier 1.0')
    sp = {}
    for name, a, b in (('none', 0, 0), ('speed sensor', 1, 0), ('network', 0, 1)):
        q = W.run(C, 0x2303E, 5, {**W.CAR, 0x9704: a, 0x971C: b, 0x6600: 97.5, 0x5FA0: 97.5, 0x67EC: 2000, 0x5E40: 0, 0x5F58: 0, 0x5F5A: 0}, None)[1]
        sp[name] = T.b2f(q[0x65FC][1])
    report('N6', sp == {'none': 97.5, 'speed sensor': 10., 'network': 10.}, f'[6600] = 97.5 km/h, fault -> [65FC]: {sp}')
    p = [int.from_bytes(C[a + 8:a + 12], 'big') for a in (0xACB40, 0xACB54, 0xACB68)]
    report('N7', p == [0xCD6E6, 0xCD706, 0xCD726], f'data pointers of the three records: {[hex(z) for z in p]}')
    c = desc_types.read_table(C, 0xAF6D8)
    flat = lambda z: [y for q in z for y in flat(q)] if isinstance(z, (list, tuple)) else [z]
    report('N8', set(flat(c['values'])) == {60.0}, f'cam coolant gate 0x0AF6D8: {sorted(set(flat(c["values"])))}')
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'docs')
    names = ('ol-fueling', 'transient-fuel', 'knock', 'avcs', 'pedal-throttle', 'turbo-character', 'channel-index', 'open-issues')
    n = {x: open(os.path.join(root, x + '.md'), encoding='utf-8').read().split('## No longer true', 1)[1].split('\n## ')[0].count('\n| ') - 1 for x in names}
    report('N9', min(n.values()) > 0, f'outdated statements listed per note: {n}, {sum(n.values())} in all')
    print('ALL PASS 9' if not bad else 'FAIL')


if __name__ == '__main__':
    main()
