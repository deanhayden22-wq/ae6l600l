#!/usr/bin/env python3
"""Plan row 1816, item 1728: is every kept value looked at, at key-on, before the program writes it again?

    python3 scripts/trace/kept_values_checked.py [--list]      about a minute; --list prints every byte range the check does not notice

Kept memory is filled by the ROM's own reset 0x048732, then each of the 8,192 bytes 0xFFFF2000..3FFF is damaged alone and the real key-on check 0x04793C runs.
  K1  the undamaged memory passes     K2  how many damaged bytes it notices, and the learned values are all among them
  K3  the second check word of a float record is repaired, not reported     K4  nothing but its own test cells is written before the check
  K5  start-up calls before the check write no kept byte     K6  the unnoticed bytes that act: idle "learned once", distance, coil test"""
import ctypes, json, os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import whole_car as W
OK = []
def say(n, good, t): OK.append(bool(good)); print(n, 'PASS' if good else 'FAIL', t, flush=True)
OWN = (0x48732, 0x86394, 0x8641C, 0x8F864, 0x717A8, 0x717B2, 0x825E0, 0x7FE5C)      # stubs of the car model that belong to this question: taken off
LEARNED = {'IAM': 0x3234, 'FLKC first cell': 0x324C - 4, 'FLKC last cell': 0x335C - 4, 'fuel learning': 0x316C, 'idle air': 0x3428, 'throttle zero': 0x20EC, 'air pressure': 0x2210, 'cam rest angle': 0x345C,
           'idle timing per cylinder': 0x320C, 'idle fuel per cylinder': 0x31BC, 'stored codes': 0x3836}
BEFORE = (0xAE50, 0x100E4, 0x10C9C, 0xFE58, 0xF86C, 0xFC7E, 0x6CD0, 0x40D4, 0xCF58, 0xC76C, 0x6624, 0x6704, 0xCB08, 0xC9CC, 0x5A18)      # task 10, 0x00DF14, calls ahead of 0x00E51C; 0x010962 fills the unused stack from ROM long 0x011CD4 up to the stack pointer, all below 0xFFFF2000 (K5)


def ready():
    e = W.Car('20.19e', 'cruise').e; c = e.c
    for k in range(0xBF00): c.flen[k] = 0
    for a in OWN: c.stub[a >> 1] = 0
    ctypes.memset(ctypes.addressof(c.ram) + 0x2000, 0, 0x9F00); e.call(0x48732, 10 ** 6)
    e.put(0x36BE, 2, 0xAA55); e.put(0x36B8, 1, 0); return e


def ranges(L):
    o = []
    for k in L:
        if o and o[-1][1] == k - 1: o[-1][1] = k
        else: o.append([k, k])
    return ' '.join(f'{a:04X}-{b:04X}' for a, b in o)


if __name__ == '__main__':
    e = ready(); c = e.c; snap = bytes(c.ram)
    def back(): ctypes.memmove(c.ram, snap, 0xC000)
    def check(): e.put(0x5B8D, 1, 9); r = e.call(0x4793C, 400000); return 9 if r else e.b(0x5B8D)
    ctypes.memset(c.seen, 0, 0xC000); good = check(); seen = bytes(c.seen)
    say('K1', good == 0 and not e.bad, f'kept memory fresh from the reset 0x048732: answer {good}')
    res = {}
    for k in range(0x2000, 0x4000):
        v = []
        for m in (1, 0x80): back(); e.put(k, 1, snap[k] ^ m); v.append(check())
        res[k] = v
    yes = [k for k in res if any(x == 1 for x in res[k])]; no = [k for k in res if res[k] == [0, 0]]; word = [k for k in no if seen[k] & 2 and not 0x3D08 <= k < 0x3D1A and not 0x3694 <= k < 0x3696]
    miss = [n for n, a in LEARNED.items() if a not in yes]
    say('K2', not miss and len(yes) + len(no) == 8192, f'{len(yes)} of 8192 bytes are noticed, {len(no)} are not; learned values that are not noticed: {miss or "none"} (tried: {", ".join(LEARNED)})')
    bad = 0
    for k in word: back(); e.put(k, 1, snap[k] ^ 1); check(); bad += e.b(k) != snap[k]
    say('K3', len(word) > 500 and not bad, f'{len(word)} of the unnoticed bytes are one of the two check words of a number; put right by the check itself: {len(word) - bad}')
    back(); first = []
    for f in (0x5B5D8, 0x5B690, 0x951F8, 0x5B73C, 0x5CB1C): ctypes.memset(c.seen, 0, 0xC000); e.call(f, 400000); first += [k for k in range(0x2000, 0x4000) if c.seen[k] & 2]
    back(); e.put(0x3694, 2, 0x0300); alone = check()
    say('K4', first == [0x3694, 0x3695] and alone == 0, f'kept bytes written by the five calls ahead of the first check: {[hex(k) for k in first]} (wake-ups counted since key-off); damaged, the check says {alone} (0 = not noticed)')
    back(); w, stop = [], []
    for f in BEFORE:
        ctypes.memset(c.seen, 0, 0xC000); r = e.call(f, 400000); w += [k for k in range(0x2000, 0x4000) if c.seen[k] & 2]
        if r: stop.append(f'{f:06X}')
    lo, hi = struct.unpack('>I', e.rom[0x11CD4:0x11CD8])[0], struct.unpack('>I', e.rom[0x3F44:0x3F48])[0]      # stack top the kernel loads; task 10 is started on it
    say('K5', not w and hi <= 0xFFFF2000, f'the unused stack is filled from {lo:08X} to at most {hi:08X}; {len(BEFORE)} start-up calls ahead of the check, kept bytes written: {[hex(k) for k in w]}; could not run to the end without the chips: {stop}')
    idle = {}
    for last in (1, 0):
        back(); [e.call(0xBDBCC, regs={4: 0xFFFF0000 | a}, fregs={4: 1.25}) for a in (0x3428, 0x3430, 0x3438)]; e.put(0x3470, 1, 1); e.put(0x3440, 1, last); e.put(0x8912, 2, struct.unpack('>H', e.rom[0xD6218:0xD621A])[0]); e.call(0x52644); idle[last] = [e.f(a) for a in (0x3428, 0x3430, 0x3438)]
    dist = {}; c.stubv[0x67A6 >> 1] = 700      # the memory chip answers 700 (1,400 km)
    for d in ((700, 700, 700), (701, 700, 700), (1, 2, 3)):
        back(); [e.put(a, 2, x) for a, x in zip((0x3140, 0x3144, 0x3148), d)]; e.call(0x2D45A); dist[d] = [e.u16(a) for a in (0x3140, 0x3144, 0x3148)]
    coil = {}
    for n in (255, 2):
        back(); e.put(0x2BFA, 1, n); c.R[4] = 0; s = set()
        for i in range(60): e.call(0x7BF3C, regs={4: i % 4}); s |= {e.b(a) for a in (0xA1FA, 0xA1FB, 0xA1FC, 0xA1FD)}
        coil[n] = s
    say('K6', idle[1] == [1.25] * 3 and idle[0] == [0.0] * 3 and all(dist[d] == [700] * 3 for d in dist) and coil[255] == coil[2] == {0},
        f'idle "learned once, last pass" 1 / 0 -> learned idle air {idle}; distance copies -> {dist}; coil test every 255 / 2 -> firings stopped {coil}')
    if '--list' in sys.argv: print(ranges([k for k in no if k not in word]))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
