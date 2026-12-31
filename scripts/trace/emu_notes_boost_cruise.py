#!/usr/bin/env python3
"""Rows 271/272: numbers and ROM statements in boost-control.md and cruise-tables.md against the bytes and the code."""
import json, re, struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, C, mk
import defs, emu_editor_limits as M, emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda r, a: struct.unpack('>f', r[a:a+4])[0]
u = lambda r, a: int.from_bytes(r[a:a+2], 'big')
S_, C_, E_ = M.ROMS['stock'], M.ROMS['20.19c'], M.ROMS['20.19e']
D = defs.load()
flat = lambda t, r: list(M.flat(D.get(t).read_raw(r)))
boost, cruise = open('docs/boost-control.md').read(), open('docs/cruise-tables.md').read()


def knock_off(iam, cells, rom=C_, passes=80):
    """runs the four steps of the knock switch-off; returns byte [5D07]"""
    e = mk(rom)
    for a in range(0x5D00, 0x5D0A, 2): e.write(A(a), 2, 0)
    for a, v in [(0x3248 + 8 * k, cells.get(k, 0.)) for k in range(35)] + [(0x3234, iam)]:
        e.steps = 0; e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v}, max_steps=1000)   # kept value with its check word
    e.write(A(0x3244), 1, 1)
    for _ in range(passes):
        for f in (0x13936, 0x13960, 0x1398E, 0x139B0): e.steps = 0; e.call(f, max_steps=3000)
    return e.read(A(0x5D07), 1)


if __name__ == '__main__':
    psi = lambda v: v * .01933677
    k = {'0xC0BD4': (psi(g(C_, 0xC0BD4)), 12.0), '0xC0BD8': (psi(g(C_, 0xC0BD8)), 13.0), '0xC0BDC': (psi(g(C_, 0xC0BDC)), .1), '0xC0BE0': (psi(g(C_, 0xC0BE0)), .097), '0xC0BF4': (g(C_, 0xC0BF4), 5.), '0xC0BFC': (g(C_, 0xC0BFC), .5), '0xC0C00': (g(C_, 0xC0C00), .65), '0xC0BF8': (g(C_, 0xC0BF8), -2.)}
    report('P1', all(abs(a - b) < .006 for a, b in k.values()) and C_[0xC0BAD] == 2, f'constants on the boost page, ROM against page: { {n: round(v[0], 3) for n, v in k.items()} }')
    pairs = {'Base Timing Primary': 'Base Timing Primary Non-Cruise', 'Base Timing Reference (AVCS)': 'Base Timing Reference Non-Cruise (AVCS related)', 'Knock Correction Advance Max': 'Knock Correction Advance Max Non-Cruise', 'Intake Cam Advance (AVCS)': 'Intake Cam Advance Angle Non-Cruise (AVCS)', 'Target Throttle Plate': 'Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)', 'Engine Load Compensation': 'Engine Load Compensation Non-Cruise (MP)', 'CL Fueling Target Comp (ECT)': 'CL Fueling Target Compensation Imm. Non-Cruise (ECT)', 'Cranking Fuel IPW Comp (RPM)': 'Cranking Fuel IPW Compensation Imm. Non-Cruise (RPM)', 'Min Primary Base Enrichment 1': 'Min Primary Base Enrichment 1 Non-Cruise'}
    bad = []; got = {}
    for n, t in pairs.items():
        r = [(sum(a != b for a, b in zip(flat(t, x), flat(t.replace('Non-Cruise', 'Cruise'), x))), len(flat(t, x))) for x in (C_, S_, E_)]; got[n] = r
        m = re.search(r'\| ' + re.escape(n) + r' \| \**(\d+)/(\d+)\** \| (\d+) \|', cruise)
        if not m or (int(m[1]), int(m[2]), int(m[3])) != (*r[0], r[1][0]) or r[0] != r[2]: bad.append((n, r, m and m[0]))
    report('P2', not bad, f'Cruise / Non-Cruise pairs, cells that differ (20.19c, stock, 20.19e), all as on the page: {got} {bad}')
    calls = json.load(open('disassembly/maps/task_calls.json'))['calls']; rate = [c['rate'] for c in calls if c['function'] == '0x060568']
    report('P3', rate == ['8 ms'] and all((u(r, 0xD9AD8), u(r, 0xD9ADA)) == (250, 375) for r in (S_, C_, E_)), f'cruise code runs every {rate}; 250 and 375 passes = {250*.008} and {375*.008} s; airflow {g(C_, 0xD9B34)} / {g(C_, 0xD9B38)} g/s')
    q = {'IAM 0.4, two cells -2.5': knock_off(.4, {3: -2.5, 9: -2.5}), 'IAM 0.4, one cell': knock_off(.4, {3: -2.5}), 'IAM 0.4, two cells -1.5': knock_off(.4, {3: -1.5, 9: -1.5}), 'IAM 0.6, two cells -2.5': knock_off(.6, {3: -2.5, 9: -2.5})}
    report('P4', list(q.values()) == [1, 0, 0, 0], f'duty switched off by knock (0x013936, 0x013960, 0x01398E, 0x0139B0): {q}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
