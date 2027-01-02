"""Row 1717: how long can a disturbed chip register stay wrong?  Item 1722.
Every bit of every register the idle loop 0x00E1B0 touches is flipped, one round runs, and the register is looked at again (network chip left out: item 365).
Then every periodic list runs once and each write to a register is noted with the rate of its list."""
import collections, json, multiprocessing as mp, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_chip_register_recheck as K
import whole_ecu as W, emu_editor_limits as M
from emu_slow_things import RUN

OK = []
MASKS = {0xE6E4: 2, 0xE6C4: 1}          # set / clear bits of a word or a byte with interrupts held


def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


def bits(n, log=lambda a, k: None):
    def f(m):
        a, k = m.R[4] & 0xFFFFFFFF, m.R[5] & 0xFFFF; v = m.read(a, n); log(a, k)
        m.write(a, n, (v | k) if m.R[6] & 0xFFFF else v & ~k)
    return f


def idle():
    e = K.car(); e.wide = {}
    for a, n in MASKS.items(): e.stub(a, fn=bits(n))
    w0 = e.write

    def write(a, n, v):
        if a & 0xFFFFFFFF >= 0xFFFFD000: e.wide[a & 0xFFFFFFFF] = max(n, e.wide.get(a & 0xFFFFFFFF, 0))
        w0(a, n, v)
    e.write = write
    for c in (0x440F, 0x441B, 0x4427): w0(0xFFFF0000 | c, 1, 90)          # wastegate, spare and vapour output are running
    one(e); one(e)
    return e


def one(e):
    e.said.clear(); e.steps = 0; e.call(0xE1B0, stop_at=(0xE276,), max_steps=10**6); return list(e.said)


def part(job):
    k, n = job; e = idle(); base = dict(e.mmios); out = {}
    for a in [x for x in sorted(base) if x >= 0xFFFFE000][k::n]:
        left = 0
        for b in range(8 * e.wide.get(a, 2)):
            e.mmios.clear(); e.mmios.update(base); e.mmios[a] = base[a] ^ 1 << b
            s = one(e)
            if e.mmios[a] != base[a] and 'halt' not in s: left |= 1 << b
        out[a] = (e.wide.get(a, 0), left)
    return out


def rates():
    W.STUBS = tuple(s for s in W.STUBS if s not in (*MASKS, 0x80C6))
    e = W.Ecu(M.ROMS['20.19c'], force=RUN, raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: 39000}, codes={'P0108'})
    H = collections.defaultdict(lambda: collections.defaultdict(int)); who = [None]

    def log(a, k):
        if a >= 0xFFFFE000 and who[0]: H[a & 0xFFFF][who[0]] |= k
    for a, n in MASKS.items(): e.e.stub(a, fn=bits(n, log))
    w0 = e.e.write; inside = [0]
    e.e.write = lambda a, n, v: (log(a & 0xFFFFFFFF, 0x10000), w0(a, n, v))[1]
    e.run(40)
    for r, l in sorted(e.lists.items()):
        for _, _, f in sorted(l): who[0] = r; e.call(f)
    who[0] = 'crank'
    for x in W.CALLS:
        if x['task'] in ('0x04A94C', '0x04AA58'): e.call(int(x['function'], 16))
    return {a: dict(v) for a, v in H.items()}


if __name__ == '__main__':
    n = 6
    with mp.Pool(n + 1) as p:
        r = p.apply_async(rates); res = {}
        for o in p.map(part, [(k, n) for k in range(n)]): res.update(o)
        H = r.get()
    # bits the start-up code sets in the registers that come back only in part (read from the bytes)
    need = {0xED18: 0xFF, 0xF482: 0xC43, 0xF42A: 0x19, 0xF42E: 6, 0xF710: 2, 0xF01E: 8, 0xF458: 0x11, 0xF459: 0x11, 0xF626: 0x11, 0xF627: 0x11, 0xEC10: 0}
    full = sorted(a & 0xFFFF for a, (w, l) in res.items() if not l); some = {a & 0xFFFF: l for a, (w, l) in res.items() if l}
    print('every bit back:', ' '.join(f'{a:04X}' for a in full))
    report('H1', len(full) == 78 and len(some) == 17, f'{len(full)} of {len(res)} registers have every bit back after one round of the idle loop; in {len(some)} only some bits are looked at')
    bad = {f'{a:04X}': f'{need[a] & l:04X}' for a, l in some.items() if a in need and need[a] & l}
    report('H2', not bad, f'bits the start-up sets and one round leaves wrong: {bad or "none"}; no fixed setting to compare (job or flag registers): {" ".join(f"{a:04X}" for a in some if a not in need)}')
    for a in sorted(H): print(f'  {a:04X}', {k: ('whole word' if v == 0x10000 else f'bits {v & 0xFFFF:04X}') for k, v in H[a].items()})
    want = {0xF510: {16}, 0xF512: {16}, 0xF594: {16}, 0xF754: {4, 8, 32, 64}, 0xF75E: {8, 32, 64, 128}, 0xF74E: {8, 64, 128}, 0xF738: {32}}
    report('H3', {a: set(v) for a, v in H.items()} == want, 'cam valves and fuel pump duty are written every 16 ms, switched outputs every 4 to 128 ms, whether they changed or not')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
