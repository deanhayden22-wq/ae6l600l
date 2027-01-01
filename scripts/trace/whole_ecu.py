"""The whole program of the ECU in the emulator: start-up list, then every periodic function of the task lists in order and at its rate.
Built for items 454 and later.  About 200 s of computer time for one second of ECU time.

    E = Ecu(rom, force={cell: value}, raw={cell: count}, codes={'P0108', ...} or None)
    E.run(ms, each=function(E, t))            t = ms since the start list
    E.f(0x620C), E.b(0x7CE8), E.said          values, and the (time, code) list of every stored-code call

What is not the car: converter counts are put straight into 0xFFFF4024..4062; `force` cells keep their value whatever the program writes;
the 30-degree list (injector and coil arming, knock) is left out; no interrupts; chip registers read back what was written.
Codes not in `codes` are switched off in the ROM copy (enable byte 0), because most sensors are only a constant here."""
import json, os, sys
R_ = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(R_, 'scripts')]
import emu_requested_torque as T, emu_start_list as SL
A = lambda a: 0xFFFF0000 | (a & 0xFFFF)
CALLS = json.load(open(os.path.join(R_, 'disassembly/maps/task_calls.json')))['calls']
ORDER = ['0x048DB8', '0x048E16', '0x04907C', '0x049A7A', '0x049BA4', '0x049CF0', '0x04A03E', '0x04A420', '0x04A674', '0x04A6C6', '0x04A6FA']
STUBS = (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4, 0xE6C4, 0x80C6, 0xBA84, 0xBAC0, 0xFDB4, 0xDCE4, 0xCA72, 0x717B2, 0x6B5A, 0x67A6, 0x6828, 0x67DC, 0x6884, 0xBEAB8, 0x118AC, 0x1002A)


def code_name(rom, slot):
    w = int.from_bytes(rom[0x9A834 + 20 * slot + 4:0x9A834 + 20 * slot + 6], 'big')
    return f'{"PCBU"[w >> 14]}{w & 0x3FFF:04X}'


class Ecu:
    def __init__(self, rom, force=None, raw=None, codes=None, kept=None, start=True):
        if codes is not None:                            # every other code is switched off the way the tune does it: enable byte 0
            rom = bytearray(rom)
            for i in range(196):            # the enable bytes run from 0x09A770 up to the code table
                if code_name(rom, i) not in codes:
                    rom[0x9A770 + i] = 0
            rom = bytes(rom)
        self.rom, self.force, self.codes, self.said, self.bad, self.t = rom, {}, codes, [], {}, 0
        e = self.e = T.machine(rom)
        SL.Hw().attach(e)
        w0 = e.write

        def write(a, n, v):
            k = a & 0xFFFF
            if self.force and (a & 0xFFFFFFFF) >= 0xFFFF0000:
                for c in (k, k & ~3):
                    if c in self.force and c <= k < c + self.force[c][0]:
                        if c == k and n == self.force[c][0]:
                            v = self.force[c][1]
                        break
            return w0(a, n, v)
        e.write = write
        self.w0 = w0
        for a in range(0x2000, 0xBF00, 4):
            w0(A(a), 4, 0)
        for s in STUBS:
            e.stub(s, r0=0)
        e.stub(0x6BC4, r0=2)
        e.stub(0x6BF0, r0=0)
        self.set(force or {}), self.count(raw or {})
        if start:
            w0(A(0x36BE), 2, 0x4055)                 # kept memory lost: first the learned-value reset, as after a battery change
            e.stub(0x48732, r0=0)                    # its body hangs without the memory chip; the parts that matter are called by the caller
            self.call(0x5CFC8)                       # ... here the scan tool's idle speed adjustment = 128 (none); 0 would mean -100 rpm
            for f in SL.calls(kept=0xFFFF)[0]:
                self.call(f, 400_000)
            for c, v in (kept or {0x3234: 1.0}).items():  # kept values with their check word: IAM 1.0 as in the tune
                e.steps = 0
                e.call(0xBDBCC, regs={4: A(c)}, fregs={4: v}, max_steps=1000)
        self.lists = {}
        for c in CALLS:
            if c['task'] in ORDER:
                self.lists.setdefault(int(c['rate'].split()[0]), []).append((ORDER.index(c['task']), c['order'], int(c['function'], 16)))
        self.crank = [int(c['function'], 16) for c in sorted((c for c in CALLS if c['task'] == '0x04AA58' and c['rate'] == 'crank'), key=lambda c: c['order'])]

        me = self

        class Seen(dict):
            """not a stub: only notes which code is reported, then lets the real function run"""
            def __contains__(d, pc):
                if pc == 0x9ED90:
                    n = code_name(rom, e.R[4] & 255)
                    if not any(x[1] == n for x in me.said):
                        me.said.append((me.t, n))
                return dict.__contains__(d, pc)
        e.stubs = Seen(e.stubs)

    def set(self, d):
        """cell -> float (4 bytes) or int (1 byte)"""
        for c, v in d.items():
            n, v = (4, T.f2b(v)) if isinstance(v, float) else (1, v)
            self.force[c] = (n, v)
            self.w0(A(c), n, v)

    def count(self, d):
        self.raw = getattr(self, 'raw', {})
        self.raw.update(d)
        for c, v in d.items():
            self.w0(A(c), 2, v)

    f = lambda s, a: T.b2f(s.e.read(A(a), 4))
    b = lambda s, a: s.e.read(A(a), 1)

    def call(self, fn, steps=80_000, r4=None):
        self.e.steps = 0
        try:
            self.e.call(fn, max_steps=steps, **({} if r4 is None else {'regs': {4: r4}}))
        except Exception as x:
            self.bad.setdefault(fn, f'{type(x).__name__} {x}'[:80])

    def run(self, ms, each=None, rpm=4400., crank=True):
        half = 30000. / rpm
        nxt = getattr(self, 'nxt', self.t + half)
        end = self.t + ms
        while self.t < end:
            self.t += 1
            if crank and self.t >= nxt:
                nxt += half
                self.quarter = (getattr(self, 'quarter', 3) + 1) % 4          # the list hands on the quarter 0..3 of the two turns
                for f in self.crank:
                    self.call(f, r4=self.quarter)
            for f in (0x4A2C, 0xA59C, 0x4CCE):           # the sensor steps of the 1 ms task 0x00E2FC: airflow, pressure, front oxygen sensor
                self.call(f)
            due = sorted(x for r, l in self.lists.items() if self.t % r == 0 for x in l)
            for _, _, f in due:
                self.call(f)
            if each:
                each(self, self.t)
        self.nxt = nxt
