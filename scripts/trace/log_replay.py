"""Feeds a car log to the whole program (fast_emu.py) and returns, per log row, the logged and the calculated value of each output.

    python3 scripts/trace/log_replay.py <log.csv> <rom name, e.g. 20.19e, or a .bin file> [first row] [rows]

IN  (straight line between rows): RPM, MAF, manifold pressure (as converter count), ATM, MPH, Accelerator, Throttle, ECT, IAT.
OUT: requested torque [8558], boost target over atmosphere [5CA4], wastegate duty [5C98], commanded mixture [6852] as AFR, timing [7E90], load [63F8].
     injector time [7D84] with dead time.  trims=True also takes AFC and AFL from the log (there is no oxygen sensor here).
Knock feedback is not simulated: FBKC and FLKC of the log are taken off the logged timing.  IAM is 1.0.
Gear is worked out by the program from speed and rpm."""
import csv, os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import fast_emu as Q, emu_editor_limits as M
# switches: ignition on; not neutral, clutch up, no power steering load (item 462)
NORMAL = {0x65BD: 1, 0x65BF: 0, 0x65B4: 0, 0x65D0: 0, 0x65C0: 0, 0x65F6: 0, 0x415C: 0, 0x726C: 0, 0x65C1: 0, 0x65AD: 0, 0x8E98: 0, 0x7CF4: 0, 0x7CF9: 0, 0x7CFA: 0, 0x7CFB: 0, 0x7CFC: 0, 0x7CFD: 0}
PSI = 51.71493


def load(path, first=0, n=None):
    out = []
    for i, r in enumerate(csv.DictReader(open(path))):
        if i < first: continue
        if n and i >= first + n: break
        try: out.append({k: float(v) if v not in ('', None) else float('nan') for k, v in r.items() if k != 'src'})
        except ValueError: continue
    return out


class Replay:
    def __init__(self, name, row, force=None, fine=True, rom=None, warm=33000, trims=False):
        self.trims = trims
        rom = rom or M.ROMS[name]; g = lambda a: struct.unpack('>f', rom[a:a + 4])[0]; self.k, self.o = g(0xD8AD8), g(0xD8ADC)
        self.x, self.p = self.cells(row); self.rpm = row['RPM']
        self.e = Q.Fast(rom, force={**self.x, **NORMAL, **(force or {})}, raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: self.count(self.p)}, codes=set(), fine=fine)
        self.e.run(warm, rpm=max(self.rpm, 500.))          # 33 s: the after-start enrichment [7A14] is gone by then

    def count(self, p): return max(0, min(65535, round((p - self.o) / self.k / 5 * 65536)))

    def cells(self, r):
        c = lambda f: (f - 32) / 1.8; atm = r['ATM(psi)'] * PSI; ect = c(r['ECT'])
        x = {0x6624: r['RPM'], 0x679C: r['RPM'], 0x6350: ect, 0x6354: ect, 0x4144: ect, 0x6364: c(r['IAT']), 0x65FC: r['MPH'] * 1.609344, 0x6600: r['MPH'] * 1.609344, 0x64D8: r['Accelerator'],
             0x62DC: r['Throttle'] * .8, 0x63C4: r['MAF'], 0x63B4: r['MAF'], 0x63CC: r['MAF'], 0x6898: atm, 0x689C: atm, 0x4130: 14.}
        if self.trims: x.update({0x76D4: 1 + r['AFC'] / 100, 0x7878: r['AFL'] / 100})
        return x, r['mrp'] * PSI + atm

    def step(self, r, ms=40, parts=10):
        x1, p1 = self.cells(r); x0, p0 = self.x, self.p; n = ms // parts
        for k in range(1, parts + 1):
            w = k / parts; self.e.set({a: x0[a] + (x1[a] - x0[a]) * w for a in x1}); self.e.count({0x4040: self.count(p0 + (p1 - p0) * w)})
            self.e.run(n, rpm=max(self.x[0x6624] + (x1[0x6624] - self.x[0x6624]) * w, 300.))
        self.x, self.p = x1, p1; e = self.e
        q = e.u16(0x6852) * .0004882812
        return {'RQTQ': e.f(0x8558), 'Trgt_Boost': e.f(0x5CA4) / PSI, 'wgdc': e.f(0x5C98), 'FFB': 14.7 / q if q > .3 else 0., 'Timing': e.f(0x7E90), 'load': e.f(0x63F8), 'gear': e.b(0x6810), 'IPW': e.f(0x7D84) / 1000}


class ColdStart(Replay):
    """from the first turn of the starter: coolant kept from the start ([6354]), key-off coolant and air pump values as given"""
    def __init__(self, name, row, stop_ect=90., pump_rise=188., force=None, **k):
        r = {**row, 'RPM': 0., 'mrp': 0., 'MAF': 0.}; self.start = None
        super().__init__(name, r, force={0x65F6: 1, 0x415C: 1, 0x726C: 1, 0x65C0: 1, 0x65D0: 1, 0x65B4: 1, **(force or {})}, warm=600, trims=True, **k)
        e = self.e; e.set({0x65F6: 0, 0x415C: 0, 0x4166: 1}); e.free(0x726C)
        for cell, v in ((0x3654, stop_ect), (0x224C, pump_rise)): e.call(0xBDBCC, regs={4: 0xFFFF0000 | cell}, fregs={4: v})
        e.put(0x225C, 2, 0x01FE); e.call(0x594F8)

    def cells(self, r):
        x, p = super().cells(r)
        if self.start is None: self.start = x[0x6354]
        return {**x, 0x6354: self.start}, p


def logged(r): return {**{k: r[k] for k in ('RQTQ', 'Trgt_Boost', 'wgdc', 'FFB', 'load', 'IPW')}, 'Timing': r['Timing'] - r['FBKC'] - r['FLKC']}


def replay(name, rows, **k):
    R = Replay(name, rows[0], **k); last = rows[0]['time']
    for r in rows:
        dt = r['time'] - last; last = r['time']
        if not 0 < dt < 1: dt = .04
        yield r, R.step(r, ms=max(10, round(dt * 100) * 10)), R


if __name__ == '__main__':
    a = sys.argv; rows = load(a[1], int(a[3]) if len(a) > 3 else 0, int(a[4]) if len(a) > 4 else None)
    print('time     rpm  psi   pedal |' + ''.join(f' {k:>15}' for k in ('RQTQ', 'Trgt_Boost', 'wgdc', 'FFB', 'Timing', 'load', 'IPW')) + '   (log / program)')
    for i, (r, o, R) in enumerate(replay(a[2], rows, trims=True, rom=open(a[2], 'rb').read() if a[2].endswith('.bin') else None)):
        if i % 5 == 0:
            l = logged(r); print(f"{r['time']:8.2f} {r['RPM']:5.0f} {r['mrp']:5.1f} {r['Accelerator']:5.1f}  |" + ''.join(f' {l[k]:7.2f}/{o[k]:7.2f}' for k in ('RQTQ', 'Trgt_Boost', 'wgdc', 'FFB', 'Timing', 'load', 'IPW')), int(r['CL/OL']), o['gear'])
    print(R.e.bad, R.e.said)
