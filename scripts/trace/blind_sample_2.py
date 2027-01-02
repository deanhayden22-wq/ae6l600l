#!/usr/bin/env python3
"""A second random sample, of the sensor, scheduler, boost, throttle, idle and cam functions, read without their labels (plan row 912)

    python3 scripts/trace/blind_sample_2.py          the sample, the verdicts, and the emulator checks of the lines that differed

The sample: seed 912, 30 of the labelled functions of 0x020000..0x02DFFF and 0x047000..0x06FFFF with 15 to 100 instructions.
The readings were made from listings without names; then the labels were opened."""
import glob, json, os, random, sys
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); sys.path.insert(0, os.path.join(R_, 'scripts'))
import sh2e_emu as E                # noqa: E402
DIFF = {'0x057492': 'WRONG: the I term is set to 0, not bumped', '0x02BF54': 'INCOMPLETE: leaves out the good count, [6C46] := 1 after 250 calls'}
A = lambda a: 0xFFFF0000 | a


def main():
    rec = {r['address'].lower(): r for r in json.load(open(os.path.join(R_, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'function'}
    C = [f for f in json.load(open(os.path.join(R_, 'disassembly/maps/function_census.json')))['functions']
         if (0x20000 <= int(f['entry'], 16) < 0x2E000 or 0x47000 <= int(f['entry'], 16) < 0x70000) and 15 <= f['insns'] <= 100 and f['entry'].lower() in rec]
    random.seed(912); P = sorted(random.sample(C, 30), key=lambda f: f['entry']); ok = []
    print('%d labelled functions of that size, %d read, %d instructions' % (len(C), len(P), sum(f['insns'] for f in P)))
    for f in P: print('  %s %-34s %s' % (f['entry'], rec[f['entry'].lower()]['name'][:34], DIFF.get(f['entry'], 'same')))

    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)
    bins = {os.path.basename(b): open(b, 'rb').read() for b in sorted(glob.glob(os.path.join(R_, 'rom', '*.bin')))}; W = {}
    for nm, img in bins.items():
        for i in (-300, 300):
            for tgt in (380, 394, 396, 400, 404, 406, 420):
                for on, step, hold in ((1, 11, 0), (1, 10, 0), (0, 50, 0), (1, 50, 1)):
                    e = E.Emu(img); e.ram_u8(A(0x2172), on); e.ram_u16(A(0x8D5C), step); e.ram_u8(A(0x8D52), hold); e.ram_u16(A(0x8D3C), tgt); e.ram_u16(A(0x8D60), 400)
                    W.setdefault((i, tgt, on, step, hold), set()).add(run(e, i))
    act = [k for k, v in W.items() if v == {0}]; keep = [k for k, v in W.items() if v == {k[0]}]
    say('T1', len(act) + len(keep) == len(W), f'0x057492, {len(bins)} files: the I term [8D48] is either kept or set to 0, never anything else ({len(act)} and {len(keep)} of {len(W)} cases)')
    say('T2', all(k[2:] == (1, 11, 0) for k in act), 'only with [2172] = 1, a target change [8D5C] over 10 counts and [8D52] = 0')
    say('T3', {k[1] for k in act if k[0] < 0} == {400, 404, 406, 420} and {k[1] for k in act if k[0] > 0} == {380, 394, 396, 400}, 'a negative I term goes when the target [8D3C] is at or above the spring rest position [8D60] (kept [2150]), a positive one when it is at or below')
    R = []
    for st, n in ((1, 20), (0, 400)):
        e = E.Emu(bins['AE5L600L 20g rev 20.19c.bin']); e.ram_u8(A(0x6C45), 1); e.ram_u8(A(0x6ACA), 0); e.ram_u8(A(0x65A2), st); first = [None, None]
        for k in range(1, n):
            e.steps = 0; e.call(0x02BF54)
            for j, a in enumerate((0x6C47, 0x6C46)):
                if first[j] is None and e.read_u8(A(a)) == 1: first[j] = k
        R.append(first)
    say('T4', R[0][0] == 7 and R[1][1] == 251, f'0x02BF54: call of the first fault mark and the first good mark, second chip line high: {R[0]}, low: {R[1]}')
    # the other labels of item 427, checked because one of them was wrong
    def w(a, pre):
        e = E.Emu(img19); [e.ram_u16(A(x), v & 0xFFFF) for x, v in pre.items()]; e.ram_f32(A(0x6598), 14.0); b = {x: e.read_u16(A(x)) for x in CELLS}; e.steps = 0; e.call(a); return e, {x for x in CELLS if e.read_u16(A(x)) != b[x]}
    img19 = bins['AE5L600L 20g rev 20.19c.bin']; CELLS = (0x8D34, 0x8D32, 0x8D18, 0x8D1A, 0x8954, 0x8968, 0x898C); S16 = lambda v: v - 65536 * (v > 32767)
    e = E.Emu(img19); e.ram_u16(A(0x624A), 1000)
    for _ in range(60): e.steps = 0; e.call(0x05703C)
    say('T5', abs(S16(e.read_u16(A(0x8D18))) - 8000 / (1 + 2219 / 4096)) < 3, f'0x05703C: with the plate held still at 1000 counts [8D18] settles at {S16(e.read_u16(A(0x8D18)))}, not 0: a filter state of the position, not a speed')
    e, c = w(0x05763E, {0x8D48: 1000, 0x8D4A: ~1000, 0x8D32: 3000})
    say('T6', c == {0x8D34} and S16(e.read_u16(A(0x8D34))) == 234, '0x05763E: writes the I term [8D34] = ([8D48] + [8D32]) * 240 / 4096 and leaves [8D32] alone')
    e = E.Emu(img19); e.ram_f32(A(0x8954), 2000.0); e.ram_f32(A(0x8968), 123.0); e.ram_u16(A(0x898C), 7); e.ram_u8(A(0x65C0), 1); e.call(0x05149A)
    say('T7', (e.read_f32(A(0x8954)), e.read_f32(A(0x8968)), e.read_u16(A(0x898C))) == (1200.0, 123.0, 7), '0x05149A: takes 800 from [8954]; [8968] and [898C] are not touched')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))


def run(e, i):
    v = i & 0xFFFF; e.ram_u16(A(0x8D48), v); e.ram_u16(A(0x8D4A), v ^ 0xFFFF); e.steps = 0; e.call(0x057492); x = e.read_u16(A(0x8D48)); return x - 65536 * (x > 32767)


if __name__ == '__main__': main()
