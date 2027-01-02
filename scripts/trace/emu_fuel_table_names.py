#!/usr/bin/env python3
"""Item 873 (plan row 673): what the lookup tables are for, by the cells that arrive at them and the cells they move.
Every routine that reads a table is run in the emulator on random states in which each RAM float carries its own address.  The value at
the lookup names the cell it came from; then the looked-up value is changed and the cells that move are the table's effect.
   A1 tables reached in a run; B1 tables whose changed value moved a cell or the answer; C1 tables that differ between stock and 20.19c;
   D1 (after publishing) the cells named in a label are among the measured ones.
Other areas use the same checks: main('<area>').      python3 scripts/trace/emu_fuel_table_names.py [area]"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import table_probe as TP
import desc_types as D
import emu_requested_torque as T
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
if os.path.exists(os.path.join(ROOT, 'disassembly')): os.chdir(ROOT)
AREAS = {'fuel': (0x2E000, 0x36000), 'open-loop': (0x36000, 0x40000), 'timing-and-knock': (0x40000, 0x48000), 'throttle': (0x48000, 0x51000), 'idle': (0x51000, 0x58000),
         'boost-cams-fans': (0x58000, 0x66000), 'sensors': (0, 0x2E000), 'self-tests': (0x66000, 0xC0000)}


def readers():
    c = json.load(open('disassembly/maps/function_census.json'))['functions']; use = {}
    for f in c if isinstance(c, list) else c.values():
        for d in f['descriptors']: use.setdefault(int(d if isinstance(d, str) else d['addr'], 16), []).append(int(f['entry'], 16))
    return use


def tables(area):
    lo, hi = AREAS[area]; return {d: fs for d, fs in readers().items() if lo <= fs[0] < hi}


def job(a): return a[0], TP.probe(a[0], a[1], a[2], 12)


def measure(tabs, seeds=300, procs=5):
    """{record: {reader: {'ax': [cells of axis 1, of axis 2], 'moves': cells, 'ret': n, 'hit': n}}}"""
    from multiprocessing import Pool
    J, R = {}, {}
    for d, fs in tabs.items():
        for f in fs[:2]: J.setdefault(f, []).append(d)
    jobs = [(f, t[i:i + 8], seeds) for f, t in J.items() for i in range(0, len(t), 8)]
    with Pool(procs) as p:
        for f, r in p.imap_unordered(job, sorted(jobs, key=lambda x: -len(x[1])), chunksize=1):
            for d, v in r.items():
                ax = []
                for i in range(1 + (d in TP.TWO)):
                    q = [k for k in sorted(v['ax'][i], key=lambda k: (-v['ax'][i][k], k)) if k != '*' and int(k, 16) > 0x2000 and v['ax'][i][k] >= max(2, .25 * v['hit'])][:1]
                    ax.append(q or (v.get('dep') or [[], []])[i][:3])
                mv = sorted((k for k in v['moves'] if k[0] != 'B'), key=lambda k: (-v['moves'][k], k))[:4]
                R.setdefault(d, {})[f] = dict(ax=ax, moves=mv, ret=v['ret'], hit=v['hit'])
    return R


def main(area):
    tabs = tables(area); R = measure(tabs); ok = True
    lab = {int(r['address'], 16): r for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if int(r['address'], 16) < 0x100000}
    def rep(n, good, t):
        nonlocal ok; ok &= good; print('PASS' if good else 'FAIL', '', n, '', t, flush=True)
    hit = [d for d in tabs if any(v['hit'] for v in R.get(d, {}).values())]; act = [d for d in hit if any(v['moves'] or v['ret'] for v in R[d].values())]
    rep('A1', len(hit) >= .5 * len(tabs), f'{len(hit)} of {len(tabs)} tables reached in a run')
    rep('B1', len(act) >= .5 * len(hit), f'{len(act)} of them move a cell or the answer of their routine when the looked-up value is changed')
    ch = [d for d in tabs if str(D.read_table(TP.C, d)) != str(D.read_table(bytes(T.STOCK), d))]
    rep('C1', True, f'{len(ch)} differ between stock and 20.19c: {[hex(d) for d in ch][:14]}')
    bad = n = 0
    for d in tabs:
        m = re.search(r'Measured: in (.*?); moves (.*?)\.', lab.get(d, {}).get('comment', ''))
        if not m: continue
        n += 1; seen = {c for v in R.get(d, {}).values() for c in sum(v['ax'], []) + v['moves']}; w = set(re.findall(r'\[(\w{4})\]', m[1] + m[2]))
        if w - seen: bad += 1; print('     ', hex(d), sorted(w - seen))
    if n: rep('D1', not bad, f'{n} labels name measured cells; {bad} name a cell not seen now')
    print(f'\n{len(tabs)} tables.', 'ALL PASS' if ok else 'FAILED'); return ok


if __name__ == '__main__': sys.exit(not main(sys.argv[1] if len(sys.argv) > 1 else 'fuel'))
