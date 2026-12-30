"""Item 391: the factory identification frame, and the order in which the vapour valve picks its mode.  Runs the real code."""
import sys; sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
def go(e, f): e.steps = 0; e.call(f, regs={4: 0}, max_steps=10**5)
BASE = dict(cool=-25., air=110., maf=600, s1=1, s2=0)
def frame(rom, **kw):
    p = {**BASE, **kw}; e = mk(rom)
    for a in (0xBE81C, 0xBE82C, 0x166BA, 0x1469A, 0x1497C, 0x14BEE, 0x14A18): e.stub(a, r0=0)
    e.stub(0x317C, r0=0); e.stub(0x3190); sent = []; e.stub(0x5FD8, r0=0, fn=lambda m: sent.append(m.R[4]))
    norm = []; e.stub(0x14540, fn=lambda m: norm.append(1))
    e.write(A(0x5DFD), 1, 0xFE); e.write(A(0x4144), 4, T.f2b(p['cool'])); e.write(A(0x4128), 4, T.f2b(p['air'])); e.write(A(0x4042), 2, p['maf'])
    e.write(A(0x447C), 2, p['s1']); e.write(A(0x447E), 2, p['s2'] << 5); go(e, 0xBF604); f = e.read(A(0x5DFD), 1)
    e.write(A(0x5DF3), 1, 0); e.write(A(0x5DF4), 1, 0)
    for _ in range(10): go(e, 0x1430A)
    return f & 1, f >> 1, len(norm), [f'{int.from_bytes(rom[s - 0:s + 4], "big"):X}' for s in sent if s < len(rom)], bytes(e.read(A(0x5D27 + i), 1) for i in range(8)).hex()
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    r = {n: frame(rom) for n, rom in BINS.items()}
    P('R1', all(v[0] == 1 and v[2] == 0 for v in r.values()), f'all six conditions: (bit, other bits, normal frames, id, bytes) {r}')
    q = {k: frame(C, **{k: v})[0] for k, v in dict(cool=-19., air=99., maf=630, s1=0, s2=1).items()}; q['cool low'] = frame(C, cool=-31.)[0]; q['air high'] = frame(C, air=121.)[0]
    n = frame(C, air=20.)
    P('R2', not any(q.values()) and n[2] == 1, f'one condition missing: {q}; then the normal frame goes out ({n[2]} per 10 passes)')
    e = mk(C); got = []; e.stub(0xC9E8, fn=lambda m: (got.append((m.R[4], m.R[5])), m.R.__setitem__(0, len(got))))
    go(e, 0x72F5E); b = {f'{a:04X}': got[e.read(A(a), 1) - 1] for a in range(0x97F1, 0x9802)}
    P('R3', b['97F5'] == (1, 10) and len(b) == 17, f'output status bytes (chip, line): {b}')
    e = mk(C); names = {0x273D6: 6, 0x273E0: 8, 0x273E8: 9, 0x273FA: 0, 0x27408: 1, 0x27478: 2, 0x27498: 10, 0x274B8: 11, 0x27538: 4, 0x27586: 5, 0x275D2: 7}
    for f in names: e.stub(f)
    st = {}; e.stub(0x652E); e.stub(0x281DC, fn=lambda m: m.R.__setitem__(0, st.get('a', 0))); e.stub(0x5EA5A, fn=lambda m: m.R.__setitem__(0, st.get('b', 0))); e.stub(0x29A40, fn=lambda m: m.R.__setitem__(0, st.get('dtc', 0)))
    e.stub(0x29BA4, r0=0); o = {}
    for nm, bits, extra in (('none', 0, {}), ('bit 5', 32, {}), ('bits 7+5', 160, {}), ('bits 7+6', 192, {}), ('key off', 160, {'keyoff': 1}), ('code', 160, {'dtc': 1})):
        st.clear(); st.update(extra); e.write(A(0x6A29), 1, bits); e.write(A(0x8E98), 1, extra.get('keyoff', 0)); e.write(A(0x6A27), 1, 0)
        for a in (0xACDF, 0xA56A, 0xACE6): e.write(A(a), 1, 0)
        go(e, 0x272E2); o[nm] = e.read(A(0x6A45), 1)
    P('R4', o['none'] == 7 and o['bit 5'] == 5 and o['bits 7+5'] == 4 and o['bits 7+6'] == 2 and o['key off'] == 0, f'vapour valve mode [6A45]: {o}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
