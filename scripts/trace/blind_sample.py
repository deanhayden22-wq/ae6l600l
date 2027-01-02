#!/usr/bin/env python3
"""A random sample of the fuel, timing and knock functions, read without their labels (plan row 903)

    python3 scripts/trace/blind_sample.py          # the sample, the verdicts, and the emulator checks of the lines that differed

The sample: seed 903, 30 of the labelled functions of 0x02E000..0x046FFF with 15 to 130 instructions.
The reading was written down first from fn_dump listings without names; then the labels were opened.
"""
import glob, json, os, random, sys
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(R_, 'scripts'))
import sh2e_emu as E                # noqa: E402

# what the blind reading had that the label had not, or the other way round; everything else said the same thing
DIFF = {'0x03C440': 'INCOMPLETE: leaves out the first test, byte [5DE0] = 1 -> never a cut',
        '0x03740C': 'INCOMPLETE: leaves out the restart at 0 after 720 s with the engine off',
        '0x038940': 'INCOMPLETE: leaves out "neutral, or a manual car" (always true on this car)'}


def emu(img): return E.Emu(img)


def main():
    rec = {r['address'].lower(): r for r in json.load(open(os.path.join(R_, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'function'}
    C = [f for f in json.load(open(os.path.join(R_, 'disassembly/maps/function_census.json')))['functions']
         if 0x2E000 <= int(f['entry'], 16) < 0x47000 and 15 <= f['insns'] <= 130 and f['entry'].lower() in rec]
    random.seed(903); P = sorted(random.sample(C, 30), key=lambda f: f['entry'])
    print('%d labelled functions of that size, %d read, %d instructions' % (len(C), len(P), sum(f['insns'] for f in P)))
    for f in P: print('  %s %-34s %s' % (f['entry'], rec[f['entry'].lower()]['name'][:34], DIFF.get(f['entry'], 'same')))
    bins = sorted(glob.glob(os.path.join(R_, 'rom', '*.bin')))
    bad = n = 0; idx = {}
    for b in bins:
        img = open(b, 'rb').read()
        for ect in range(-50, 131, 5):
            for rpm, mp, cap in ((0, 760, 100), (800, 250, 100), (3000, 900, 0), (6500, 1700, 0), (3000, 300, 50)):
                e = emu(img)
                for a, v in ((0xFFFF6350, ect), (0xFFFF6624, rpm), (0xFFFF620C, mp), (0xFFFF7D04, cap), (0xFFFF7A20, 0.0)): e.ram_f32(a, float(v))
                e.ram_u16(0xFFFF7D0C, 0); e.call(0x0152A4); n += 1; bad += e.read_u8(0xFFFF5DE0) != 1
        for able in (0, 1):
            for bit in (0, 1):
                for cap in (0.0, 3.0, 50.0, 100.0):
                    e = emu(img); e.ram_u8(0xFFFF5DE0, able); e.ram_u8(0xFFFF5F94, bit); e.ram_f32(0xFFFF7D04, cap); e.call(0x03C440)
                    idx.setdefault((able, bit, cap), set()).add(e.read_u8(0xFFFF7D10))
    print('[5DE0] after 0x0152A4, %d bins, coolant -50..130 C, five running states: %d runs, %d not 1' % (len(bins), n, bad))
    print('[7D10] after 0x03C440 (8 = no cut), all bins:')
    for k, v in sorted(idx.items()): print('  [5DE0]=%d  frame bit %d  [7D04]=%5.1f  ->  %s' % (*k, sorted(v)))
    img = open(os.path.join(R_, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
    print('[3194] after 0x03740C, 50.0 before, [7A54] = 1.5:')
    for run, prev, off in ((1, 0, 800.0), (1, 0, 719.0), (1, 1, 800.0), (0, 0, 800.0)):
        e = emu(img); e.ram_u8(0xFFFFAF3B, run); e.ram_u8(0xFFFF7A74, prev); e.ram_f32(0xFFFF8EAC, off); e.ram_f32(0xFFFF7A54, 1.5); e.ram_f32(0xFFFF3194, 50.0)
        e.stub(0x317C, r0=0); e.stub(0x3190, r0=0); e.call(0x03740C); print('  engine has run %d (before %d), off for %4.0f s  ->  %.1f' % (run, prev, off, e.read_f32(0xFFFF3194)))


if __name__ == '__main__': main()
