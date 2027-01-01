"""The whole-ECU run of whole_ecu.py on a compiled interpreter (fast_emu.c), about a thousand times faster. Needs gcc; builds out/fast_emu.so.

    E = Fast(rom, force=, raw=, codes=, kept=, fine=False)      as whole_ecu.Ecu; fine=True also runs the 30-degree list (injector times, spark dwell)
    E.run(ms, each, rpm), E.set({cell: value}), E.count({cell: count}), E.f(cell), E.b(cell), E.u16(cell), E.said, E.bad
    E.said = failed tests: every code 0x09ED90 was CALLED with, also those switched off in the table 0x09A770, which are never stored (item 513)

emu_fast_emu.py compares it with scripts/sh2e_emu.py on every function of every task list."""
import ctypes, os, subprocess, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import whole_ecu as W
T, A = W.T, W.A
OUT = os.path.join(W.R_, 'out'); SO = os.path.join(OUT, 'fast_emu.so'); SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fast_emu.c')
U = ctypes.c_uint32
ERR = ('', 'misaligned access', 'unmapped address', 'write to ROM', 'undecodable', 'step limit', 'branch in a delay slot', 'write to SR', 'fetch outside ROM')


class Cpu(ctypes.Structure):
    _fields_ = [('R', U * 16), ('FR', U * 16)] + [(n, U) for n in 'pc pr gbr vbr mach macl fpul fpscr T S Q M steps err erra nlog'.split()] + [
        ('log', U * 256), ('rom', ctypes.c_uint8 * 0x100000), ('ram', ctypes.c_uint8 * 0xC000), ('hw', U * 0x4000), ('stub', ctypes.c_uint8 * 0x80000),
        ('stubv', U * 0x80000), ('flen', ctypes.c_uint8 * 0xC000), ('fval', U * 0xC000), ('lo', ctypes.c_uint64), ('hi', ctypes.c_uint64), ('seen', ctypes.c_uint8 * 0xC000), ('sp', U)]


def lib():
    if not os.path.exists(SO) or os.path.getmtime(SO) < os.path.getmtime(SRC):
        os.makedirs(OUT, exist_ok=True); tmp = f'{SO}.{os.getpid()}'
        subprocess.run(['gcc', '-O2', '-mfma', '-frounding-math', '-ffp-contract=off', '-shared', '-fPIC', '-o', tmp, SRC], check=True); os.replace(tmp, SO)
    L = ctypes.CDLL(SO); L.run_list.restype = L.run_list_r4.restype = ctypes.c_uint64
    assert L.cpu_size() == ctypes.sizeof(Cpu)
    return L


class Fast:
    def __init__(self, rom, force=None, raw=None, codes=None, kept=None, fine=False, start=True, sensors=False):
        self.L = lib(); self.c = c = Cpu(); w = W.Ecu(rom, force, raw, codes, kept, start)
        self.slow, self.force, self.said, self.bad, self.t, self.rom = w, w.force, list(w.said), dict(w.bad), 0, w.rom
        c.fpscr = 0x00040001; c.sp = 0xFFFFBF00; self.copy(w.e)
        for a, (r0, fr0, fn) in dict.items(w.e.stubs):
            assert fr0 is None and fn is None
            c.stub[a >> 1] = 1 if r0 is None else 2; c.stubv[a >> 1] = (r0 or 0) & 0xFFFFFFFF
        c.stub[0x9ED90 >> 1] |= 4
        for k, (n, v) in w.force.items(): c.flen[k] = n; c.fval[k] = v & 0xFFFFFFFF
        fns = lambda l: (U * len(l))(*l)
        self.sensor = fns([0x4A2C, 0xA59C, 0x4CCE]); self.lists = sorted((r, fns([f for *_, f in sorted(l)])) for r, l in w.lists.items())
        # lists that are due together run in the order of whole_ecu.py: by list, then by place in the list
        self.order = sorted((x[0], x[1], r, x[2]) for r, l in w.lists.items() for x in l); self.cache = {}
        if sensors:                                    # what the task bodies do themselves before their list: converter words to volts, degrees, per cent
            H = {0x48E16: (4, (0x5A20, 0xC5FC, 0x56F4)), 0x4907C: (8, (0x5840, 0xD658)), 0x49BA4: (16, (0xC36C, 0xA844)), 0x49CF0: (32, (0x5798,)),
                 0x4A03E: (64, (0xD4FC, 0x812C, 0xACFC)), 0x4A420: (128, (0x658C, 0x5980, 0x81C8))}
            self.order = sorted(self.order + [(W.ORDER.index(f'0x{t:06X}'), n - 99, r, f) for t, (r, l) in H.items() for n, f in enumerate(l)])
            for f in (0x47B66, 0x5A18, 0x5978, 0x5790, 0x5834, 0x6584, 0xC5FC, 0xD64C, 0xD4EC, 0x81C0, 0x8124, 0x56EC, 0xACF4): self.call(f)
        self.crank = fns(w.crank); self.fine = fns([int(x['function'], 16) for x in sorted((x for x in W.CALLS if x['task'] == '0x04A94C'), key=lambda x: x['order'])]) if fine else None
        self.next30 = 0.; self.step30 = 0; self.instructions = 0; self.fns = fns

    def copy(self, e):
        c = self.c; ctypes.memmove(c.rom, bytes(e.rom), 0x100000); ctypes.memmove(c.ram, bytes(e.ram), 0xC000)
        for a in range(0x4000): c.hw[a] = e.read(0xFFFFC000 + a, 1) & 0xFFFFFFFF
        for n in range(16): c.R[n], c.FR[n] = e.R[n], e.FR[n]
        for n in 'gbr vbr mach macl fpul T S Q M'.split(): setattr(c, n, getattr(e, n) & 0xFFFFFFFF)

    def raw(self, a, n): return int.from_bytes(bytes(self.c.ram[a:a + n]), 'big')
    def put(self, a, n, v): self.c.ram[a:a + n] = list((v & ((1 << 8 * n) - 1)).to_bytes(n, 'big'))
    f = lambda s, a: T.b2f(s.raw(a, 4))
    b = lambda s, a: s.raw(a, 1)
    u16 = lambda s, a: s.raw(a, 2)

    def set(self, d):
        for k, v in d.items():
            n, v = (4, T.f2b(v)) if isinstance(v, float) else (1, v)
            self.c.flen[k] = n; self.c.fval[k] = v & 0xFFFFFFFF; self.put(k, n, v)

    def free(self, *cells):
        for k in cells: self.c.flen[k] = 0

    def count(self, d):
        for k, v in d.items(): self.put(k, 2, v)

    def call(self, fn, limit=80_000, regs=None, fregs=None):
        for k, v in (regs or {}).items(): self.c.R[k] = v & 0xFFFFFFFF
        for k, v in (fregs or {}).items(): self.c.FR[k] = T.f2b(v)
        r = self.L.run(ctypes.byref(self.c), fn, limit)
        if r: self.bad.setdefault(fn, f'{ERR[r]} {self.c.erra:06X}')
        return r

    def go(self, l, r4=None):
        bad = (U * len(l))(); a = (ctypes.byref(self.c), l, len(l), 80_000, bad)
        self.instructions += self.L.run_list(*a) if r4 is None else self.L.run_list_r4(*a, r4)
        for i, x in enumerate(bad):
            if x: self.bad.setdefault(l[i], ERR[x])
        for i in range(self.c.nlog):
            n = W.code_name(self.rom, self.c.log[i] & 255)
            if not any(x[1] == n for x in self.said): self.said.append((self.t, n))
        self.c.nlog = 0

    def run(self, ms, each=None, rpm=4400., crank=True):
        """rpm may be a function of nothing, asked at every 30 degrees"""
        for _ in range(ms):
            self.t += 1
            while crank and self.t >= self.next30:
                r = rpm() if callable(rpm) else rpm
                if r <= 0: self.next30 = self.t + 1; break
                self.next30 = max(self.next30, self.t - 5) + 5000. / r
                self.step30 = (self.step30 + 1) % 24
                if self.fine:
                    for i in range(4): self.put(0x429B + 28 * i, 1, 0)                             # stands in for the injector timers: last pulse finished
                    self.go(self.fine, self.step30)                                      # r4 = crank step 0..23
                if self.step30 % 6 == 0: self.go(self.crank, self.step30 // 6)                     # r4 = quarter 0..3
            self.go(self.sensor)
            k = tuple(r for r, _ in self.lists if self.t % r == 0)
            if k not in self.cache: self.cache[k] = self.fns([f for *_, r, f in self.order if r in k])
            self.go(self.cache[k])
            if each: each(self, self.t)
