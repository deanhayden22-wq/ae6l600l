#!/usr/bin/env python3
"""Plan row 927, item 1130: twenty large functions (over 130 instructions) of 0x02E000..0x06FFFF read blind, and the one that differed run.

    python3 scripts/trace/blind_sample_3.py        the sample, the verdicts, and the emulator checks

The sample: seed 20270102, 20 of the functions of that size.  Two of them are access-lock code and were set aside.  Eighteen were read by readers who had only the listing and the ROM's numbers."""
import glob, json, os, random, sys
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); sys.path.insert(0, os.path.join(R_, 'scripts'))
from multiprocessing import get_context  # noqa: E402
import sh2e_emu as E                # noqa: E402
A = lambda a: 0xFFFF0000 | a
ASIDE = ('0x04E476', '0x04EC06')
DIFF = {'0x061294': 'WRONG: it starts only after 50 counts of key-off, not "for at most 50"; and the closing step was left out', '0x04F368': 'NO LABEL: the self-test run of the torque request parts',
        '0x030F02': 'INCOMPLETE: the third term is always 0', '0x042506': 'INCOMPLETE: label names no numbers (they are in fn_042506_trace.txt)'}


def keyoff(img, cool, ms=6000, start=None):
    """the two callers at their own rates: 0x0606A6 every 4 ms, 0x060568 every 8 ms; returns [(ms, duty, direction, done, count)] at each change"""
    e = E.Emu(img); e.ram_u8(A(0x90BD), 1); e.ram_u8(A(0x65BD), 1); e.ram_f32(A(0x217C), cool); e.ram_f32(A(0x6350), 90.0); e.ram_f32(A(0x6364), 25.0); out = []; msg = []
    for a in (0x317C, 0x3190, 0xDCE4): e.stub(a, r0=0)      # interrupt lock and message call
    def call(a):
        e.steps = 0; e.call(a)
    for t in range(-400, ms, 4):
        if t == 0: e.ram_u8(A(0x65BD), 0)
        if start is not None and t == start: e.ram_u8(A(0x65BD), 1)
        call(0x0606A6)
        if t % 8 == 0:
            call(0x060568)
            s = (round(e.read_f32(A(0x9094)), 1), e.read_u8(A(0x90BB)), e.read_u8(A(0x90C0)), e.read_u8(A(0x90BF)))
            if t >= 0 and (not out or out[-1][1:5] != s): out.append((t,) + s + (e.read_u8(A(0x9122)),))
    return out


def main():
    rec = {r['address'].lower(): r for r in json.load(open(os.path.join(R_, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'function'}
    C = [f for f in json.load(open(os.path.join(R_, 'disassembly/maps/function_census.json')))['functions'] if 0x2E000 <= int(f['entry'], 16) < 0x70000 and f['insns'] > 130]
    random.seed(20270102); P = sorted(random.sample(C, 20), key=lambda f: f['entry']); ok = []
    print('%d functions of that size, %d drawn, %d read, %d instructions' % (len(C), len(P), len(P) - 2, sum(f['insns'] for f in P if f['entry'] not in ASIDE)))
    for f in P:
        a = f['entry']; print('  %s %-34s %s' % (a, '(access-lock code, set aside)' if a in ASIDE else rec.get(a.lower(), {}).get('name', '-')[:34], '' if a in ASIDE else DIFF.get(a, 'same')))

    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)
    bins = {os.path.basename(b): open(b, 'rb').read() for b in sorted(glob.glob(os.path.join(R_, 'rom', '*.bin')))}; img = bins['AE5L600L 20g rev 20.19c.bin']
    T = keyoff(img, 25.0); print('  ms after key-off, duty %, direction [90BB], running [90C0], done [90BF], count [9122]')
    for r in T: print('   ', r)
    run = [r for r in T if r[3] == 1]
    say('V1', run and run[0][5] == 51 and all(r[3] == 0 for r in T if r[5] <= 50), 'nothing moves until the count [9122] has passed 50; first drive %s ms after key-off' % (run[0][0] if run else '-'))
    say('V2', [r[1] for r in run] == [35.0, 15.0, 0.0, 25.1] or [r[1] for r in run] == [35.0, 15.0, 25.1], 'the order of duties is %s' % [r[1] for r in run])
    say('V3', T[-1][4] == 1 and T[-1][1] == 0.0, 'then done, motor at 0, at %d ms' % T[-1][0])
    with get_context('fork').Pool(8) as p: same = [x for x in p.starmap(keyoff, [(b, 25.0) for b in bins.values()]) if x == T]
    say('V4', len(same) == len(bins), 'the same in %d of %d files' % (len(same), len(bins)))
    Q = keyoff(img, 25.0, start=100); say('V5', all(r[3] == 0 for r in Q), 'key on again after 100 ms: the sequence never starts')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))


if __name__ == '__main__': main()
