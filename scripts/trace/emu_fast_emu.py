#!/usr/bin/env python3
"""Compiled interpreter against scripts/sh2e_emu.py: same RAM, registers and step count after every function of every task list, and on random float operands."""
import ctypes, random, struct, sys, time
sys.path[:0] = ['scripts/trace', 'scripts']
import fast_emu as Q, whole_ecu as W, emu_editor_limits as M
A = W.A; OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
RUN = {0x6624: 4400., 0x679C: 4400., 0x6350: 90., 0x6354: 90., 0x4144: 90., 0x6364: 30., 0x65FC: 80., 0x64D8: 100., 0x62DC: 84., 0x63C4: 200., 0x63B4: 200., 0x6898: 745., 0x689C: 745., 0x4130: 14.,
       0x6810: 3, 0x5FC0: 3, 0x65BD: 1, 0x65C0: 0, 0x65F6: 0, 0x415C: 0, 0x726C: 0, 0x6254: 0, 0x65C1: 0, 0x65AD: 0, 0x8E98: 0, 0x7CF4: 0}


def lockstep(name, force, ms):
    q = Q.Fast(M.ROMS[name], force=force, raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: 39000}, fine=True); w = q.slow; e = w.e; n = 0; diff = []; bad = 0
    def one(f):
        nonlocal n, bad
        e.steps = 0; err = ''
        try: e.call(f, max_steps=80_000)
        except Exception as x: err = str(x)
        r = q.L.run(ctypes.byref(q.c), f, 80_000); n += e.steps
        if err or r:
            bad += 1
            if bool(err) != bool(r): diff.append((hex(f), err[:60], Q.ERR[r]))
            q.copy(e); return
        ram = bytes(q.c.ram) == bytes(e.ram); regs = all(q.c.R[i] == e.R[i] and q.c.FR[i] == e.FR[i] for i in range(16)) and all(getattr(q.c, k) == getattr(e, k) for k in 'gbr mach macl fpul T S Q M'.split())
        if not (ram and regs and q.c.steps == e.steps): diff.append((hex(f), [hex(a) for a in range(0xC000) if q.c.ram[a] != e.ram[a]][:4], regs, q.c.steps, e.steps)); q.copy(e)
    for t in range(1, ms + 1):
        for f in list(q.sensor) + [f for *_, r, f in q.order if t % r == 0 or t == 3]: one(f)
        if t % 7 == 0:
            for f in list(q.fine) + list(q.crank): one(f)
    return n, diff, bad


def floats(k=40000):
    """random and edge operands through fadd, fsub, fmul, fdiv, fmac, float, ftrc, fcmp"""
    import sh2e_emu as E
    rom = bytearray(0x100000); ops = [0xF120, 0xF121, 0xF122, 0xF123, 0xF12E, 0xF124, 0xF125]; code = b''
    for i, o in enumerate(ops):
        rom[0x1000 + 16 * i:0x1000 + 16 * i + 6] = o.to_bytes(2, 'big') + bytes.fromhex('000B0009')
    rom[0x1100:0x1108] = bytes.fromhex('F23D') + bytes.fromhex('F12D') + bytes.fromhex('000B0009')          # ftrc fr2,fpul; float fpul,fr1
    e = E.Emu(bytes(rom)); c = Q.Cpu(); L = Q.lib(); ctypes.memmove(c.rom, bytes(rom), 0x100000); R = random.Random(1); bad = 0
    edge = [0, 0x80000000, 1, 0x007FFFFF, 0x00800000, 0x3F800000, 0xBF800000, 0x7F7FFFFF, 0xFF7FFFFF, 0x7F800000, 0xFF800000, 0x7FC00000, 0x4F000000, 0xCF000000, 0xCF000001, 0x34000000]
    for _ in range(k):
        v = [R.choice(edge) if R.random() < .15 else R.getrandbits(32) if R.random() < .3 else (R.getrandbits(1) << 31 | R.randrange(110, 145) << 23 | R.getrandbits(23)) for _ in range(3)]
        if R.random() < .1: v[1] = v[2] ^ 0x80000000
        for a in [0x1000 + 16 * i for i in range(len(ops))] + [0x1100]:
            for i in range(3): e.FR[i] = c.FR[i] = v[i]
            e.steps = 0; e.T = c.T = 0; e.call(a); L.run(ctypes.byref(c), a, 100)
            if any(e.FR[i] != c.FR[i] for i in range(3)) or e.T != c.T:
                bad += 1
                if bad < 6: print(hex(a), [hex(x) for x in v], hex(e.FR[1]), hex(c.FR[1]), e.T, c.T)
    return bad


if __name__ == '__main__':
    b = floats(); report('C1', b == 0, f'40000 random and edge operand sets through 9 float instructions: {b} differences')
    for name, f, ms in (('20.19e', RUN, 40), ('stock', {**RUN, 0x6624: 900., 0x679C: 900., 0x64D8: 0., 0x62DC: 2., 0x63C4: 4., 0x63B4: 4., 0x65FC: 0.}, 24)):
        n, d, bad = lockstep(name, f, ms)
        report('C2', not d, f'{name}: {n} instructions in lockstep, RAM and registers compared after every function: differences {d[:4]}; {bad} functions stop with the same error in both')
    q = Q.Fast(M.ROMS['20.19e'], force=RUN, raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: 39000}); t = time.time(); q.run(1000); t = time.time() - t
    report('C3', t < 5, f'one second of ECU time: {q.instructions} instructions in {t:.2f} s')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
