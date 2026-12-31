#!/usr/bin/env python3
"""Row 273: how long the slow things take. Instruction counts from the whole program (whole_ecu.py), memory-chip save with a model of the chip.
Instruction counts are a lower bound for time: the processor does at most one instruction per clock."""
import json, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import whole_ecu as W, emu_editor_limits as M, emu_misfire_table_save as X
A, T = X.A, X.T
OK = []
CLOCK = 80e6      # SH7058 data sheet: 80 MHz, four times the 20 MHz of item 218. Not in the ROM.
RUN = {0x6624: 4400., 0x679C: 4400., 0x6350: 90., 0x6354: 90., 0x4144: 90., 0x6364: 30., 0x65FC: 80., 0x64D8: 100., 0x62DC: 84., 0x63C4: 200.,
       0x6898: 745., 0x689C: 745., 0x4130: 14., 0x6810: 3, 0x5FC0: 3, 0x65BD: 1, 0x65C0: 0, 0x65F6: 0, 0x415C: 0, 0x726C: 0, 0x6254: 0,
       0x65C1: 0, 0x65AD: 0, 0x8E98: 0, 0x7CF4: 0}


def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


def save(n, busy):
    """n marked cells; the chip answers 'busy' for `busy` checks after each write. -> passes, writes, different chip addresses"""
    e = T.machine(X.C); e.init[:] = b'\x01' * len(e.init); chip = {}; last = [None]; left = [0]; w = []
    for lo, hi in ((0x71E0, 0x7200), (0x6C48, 0x6C64), (0x25CC, 0x2AAC), (0x2AB4, 0x2BEC), (0x2C00, 0x2D38)):
        for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    e.write(A(0x4130), 4, T.f2b(14.)); e.write(A(0x71F2), 1, 90)
    for i in range(n):
        c, k = divmod(i, 39); a = A(0x2C00 + 2 * k)
        e.write(A(0x25CC + 312 * c + 4 * k), 2, 0x8000 + i); e.write(a, 1, e.read(a, 1) | 1 << c)
    for f in (0x67DC, 0x317C, 0x3190): e.stub(f, r0=0)

    def busy_(m): m.R[0] = int(left[0] > 0); left[0] = max(0, left[0] - 1)
    def word(m): last[0] = tuple(m.R[i] & 0xFFFF for i in (4, 5, 6)); m.R[0] = 0
    def put(m): chip[last[0][1]] = last[0][2]; left[0] = busy; w.append(last[0][1]); m.R[0] = 0
    e.stub(0x6884, fn=busy_); e.stub(0x6B5A, fn=word); e.stub(0x6828, fn=put)
    e.stub(0x67A6, fn=lambda m: m.R.__setitem__(0, chip.get(last[0][1], 0xFFFF)))
    for p in range(1, 3000):
        e.steps = 0; e.call(0x2C7C0, max_steps=100000)
        if e.read(A(0x6C5D), 1) == 1 and e.read(A(0x6C5E), 1) == 1: return p, len(w), len(chip)


def counts():
    e = W.Ecu(M.ROMS['20.19c'], force=RUN, raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: 39000}, codes={'P0108'})
    e.run(130)
    def c(fs):
        n = 0
        for f in fs: e.call(f); n += e.e.steps
        return n
    o = {r: c([x[2] for x in sorted(l)]) for r, l in sorted(e.lists.items())}
    o[1] += c((0x4A2C, 0xA59C, 0x4CCE)); o['half turn'] = c(e.crank)
    fine = [int(x['function'], 16) for x in sorted((x for x in W.CALLS if x['task'] == '0x04A94C'), key=lambda x: x['order'])]
    o['30 degrees'] = sum(c(fine) for _ in range(6)) // 6
    e.e.steps = 0; e.e.call(0xE1B0, stop_at=(0xE276,), max_steps=2_000_000); o['background round'] = e.e.steps
    o['tables back'] = c([0x2D17E])
    o['start list'] = c([f for f in W.SL.calls(kept=0xFFFF)[0]])
    return o, e.bad


if __name__ == '__main__':
    o, bad = counts()
    report('S1', not bad, f'instructions per pass: {o}; functions that could not run: {bad}')
    per = sum(v * 1000 / k for k, v in o.items() if isinstance(k, int)); L = {}
    for rpm in (800, 4400, 7000):
        i = per + o['half turn'] * rpm / 30 + o['30 degrees'] * rpm / 5
        L[rpm] = (round(i / 1e6, 1), round(100 * i / CLOCK), round(o['background round'] / (CLOCK - i) * 1000, 2), round(o['background round'] / (CLOCK / 2 - i) * 1000, 2))
    report('S2', all(v[1] < 50 for v in L.values()), f'rpm: million instructions per second, % of the clock, background round in ms at 1 and at 2 clocks per instruction: {L}')
    s = {(n, b): save(n, b) for n in (1, 39, 156) for b in (0, 1)}
    report('S3', all(v == (1 + n * (1 + b), n, n) for (n, b), v in s.items()), f'(marked cells, busy checks): passes, writes, cells in the chip: {s}; full save {157*.008:.1f} to {313*.008:.1f} s')
    calls = json.load(open('disassembly/maps/task_calls.json'))['calls']
    r = {c['function']: (c['task'], c['rate']) for c in calls if c['function'] in ('0x02C270', '0x03E8DC')}
    report('S4', r == {'0x02C270': ('0x049A7A', '8 ms'), '0x03E8DC': ('0x04A94C', 'crank')}, f'who calls what: {r}; the spark counter adds one at step 4 of [65F1], once per half turn')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
