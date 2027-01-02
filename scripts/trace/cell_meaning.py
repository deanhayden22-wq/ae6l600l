"""Helper for the "what does this cell mean" checks (corrections items 800 and later).

    K = Kit()                      20.19c, stock and 20.19e; K.rom is 20.19c
    K.fuzz(name, entry, inputs, oracle, n)
        runs the ROM routine n times on random inputs and compares the cells with `oracle`, a rule written in Python from the meaning.
        inputs: {address: (kind, list of values or (low, high))}   kind: b = byte, h = u16, f = float, F = four bytes as a float list
        oracle(x) -> {address: value}; x[address] is the input.  None as value = "unchanged".
    K.cal(kind, address)           a calibration number of 20.19c

Every trial starts from zeroed RAM.  Interrupt mask calls are stubbed; `stubs` may name more."""
import os, random, sys
H = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(H, '..'), H]
import emu_requested_torque as T
A = lambda a: 0xFFFF0000 | (a & 0xFFFF)
SIZE = {'b': 1, 'h': 2, 'f': 4, 'w': 4}


class Kit:
    def __init__(self, seed=1):
        self.rom, self.stock, self.e19 = T.REAL, T.STOCK, T.REV_E
        self.r, self.bad, self.trials = random.Random(seed), [], 0
        self.seen = {}

    def cal(self, k, a, rom=None):
        v = int.from_bytes((rom or self.rom)[a:a + SIZE[k]], 'big')
        return T.b2f(v) if k == 'f' else v

    def report(self, sec, ok, text):
        print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
        if not ok: self.bad.append(sec)

    def put(self, e, a, k, v):
        e.write(A(a), SIZE[k], T.f2b(v) if k == 'f' else int(v))

    def get(self, e, a, k):
        v = e.read(A(a), SIZE[k])
        return T.b2f(v) if k == 'f' else v

    def machine(self, stubs=(), rom=None):
        e = T.machine(rom or self.rom)
        for a in range(0x2000, 0xBF00, 4): e.write(A(a), 4, 0)
        for s in (0xBE81C, 0xBE82C): e.stub(s, r0=0)
        for s in (stubs.items() if isinstance(stubs, dict) else ((s, 0) for s in stubs)): e.stub(s[0], r0=s[1])
        return e

    def pick(self, v):
        if isinstance(v, tuple):
            lo, hi = v
            return self.r.uniform(lo, hi) if isinstance(lo, float) else self.r.randint(lo, hi)
        return self.r.choice(v)

    def fuzz(self, sec, entry, inputs, oracle, n=300, stubs=(), regs=None, fregs=None, text=''):
        """oracle values are compared with the kind in `inputs`, or b when the address is not an input; (kind, value) sets the kind."""
        wrong, values = 0, {}
        first = None
        base = self.machine(stubs)
        ram0, init0 = bytes(base.ram), bytes(base.init)
        for _ in range(n):
            base.ram[:], base.init[:] = ram0, init0
            x = {}
            for a, (k, v) in inputs.items():
                v = self.pick(v)
                if k == 'f': v = T.b2f(T.f2b(v))
                x[a] = v; self.put(base, a, k, v)
            fr = {}
            for i, (_, v) in (fregs or {}).items():
                fr[i] = x[f'fr{i}'] = T.b2f(T.f2b(self.pick(v)))
            base.steps = 0
            base.call(entry, regs=regs, fregs=fr)
            for a, v in oracle(x).items():
                k = inputs[a][0] if a in inputs else 'b'
                if isinstance(v, tuple): k, v = v
                if v is None: v = x.get(a, 0)
                g = self.get(base, a, k)
                values.setdefault(a, set()).add(round(g, 3) if k == 'f' else g)
                if (abs(g - v) > 1e-3 + 1e-5 * abs(v)) if k == 'f' else g != int(v):
                    wrong += 1; first = first or (f'{a:04X}', g, v, {(f'{p:04X}' if isinstance(p, int) else p): q for p, q in x.items()})
        self.trials += n
        for a, s in values.items(): self.seen.setdefault(a, set()).update(s)
        show = '; '.join(f'[{a:04X}] {sorted(s)}' if len(s) < 7 else f'[{a:04X}] {min(s)}..{max(s)}' for a, s in values.items())
        flat = [f'{a:04X}' for a, s in values.items() if len(s) < 2]
        self.report(sec, wrong == 0, f'{text}: {n} trials, {wrong} differ.  Seen: {show}' + (f'  (one value only: {flat})' if flat else '') + (f'  first {first}' if first else ''))

    def same(self, sec, spans):
        """code and numbers identical in the three bins?"""
        d = [f'{p:06X}' for p, q in spans if not self.rom[p:q] == self.stock[p:q] == self.e19[p:q]]
        self.report(sec, True, f'{len(spans)} code spans, different between 20.19c, stock and 20.19e: {d or "none"}')

    def done(self):
        print(f'\n{self.trials} trials.', 'ALL PASS' if not self.bad else f'FAILED: {self.bad}')
        sys.exit(1 if self.bad else 0)
