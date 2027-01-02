#!/usr/bin/env python3
"""Row 907: do the numbers on the front pages still hold in the newest file?  Front pages: CLAUDE.md, findings-for-the-tune.md, channel-index.md.

    python3 scripts/trace/front_page_revs.py [file.bin]      # default: the third and last 20.19g, compared with 20.19c

Three files have had the name 20.19g. The last one (sha256 0d0d2640...) came with commit d22d4a1; it is read from git, because a branch
cut earlier still has an older one in rom/.

Lists every ROM address and every table name on the pages whose bytes differ between the two files: those lines must be read.
Then checks the statements of the pages that are about whole tables, in every 20.19 file."""
import hashlib, os, re, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.join(H, '..')]; os.chdir(os.path.join(H, '..', '..'))
import defs, desc_types as DT                                     # noqa: E402
REV = ['stock', '20.19c', '20.19e', '20.19f']; NEW = '20.19g'
B = {n: open('rom/ae5l600l.bin' if n == 'stock' else f'rom/AE5L600L 20g rev {n}.bin', 'rb').read() for n in REV}
B[NEW] = open(sys.argv[1], 'rb').read() if len(sys.argv) > 1 else subprocess.run(['git', 'show', 'd22d4a1:rom/AE5L600L 20g rev 20.19g.bin'], capture_output=True, check=True).stdout
D = defs.load(); C, G = B['20.19c'], B[NEW]
PAGES = ('CLAUDE.md', 'docs/findings-for-the-tune.md', 'docs/channel-index.md')
if __name__ == '__main__':
    T = {}
    for t in (D.tables.values() if isinstance(D.tables, dict) else D.tables):
        try: T[t.name.rstrip('_')] = (t.address, t.read(C) != t.read(G))
        except Exception: pass
    ch = {n for n, (a, c) in T.items() if c}; print('20.19g read: sha256', hashlib.sha256(G).hexdigest()[:16], '| the one in rom/ here:', hashlib.sha256(open('rom/AE5L600L 20g rev 20.19g.bin', 'rb').read()).hexdigest()[:16])
    print('tables with other values in', NEW + ':', len(ch), 'of', len(T)); n = 0
    for p in PAGES:
        for i, l in enumerate(open(p, encoding='utf-8'), 1):
            A = [int(x, 16) for x in re.findall(r'0x(0?[0-9A-Fa-f]{5})(?![0-9A-Fa-f])', l)]; n += len(A); h = []
            for a in A:
                if a < 0xA9000: continue
                if C[a:a + 4] != G[a:a + 4]: h.append(hex(a))
                else:
                    try:
                        if DT.read_table(C, a) != DT.read_table(G, a): h.append(hex(a) + ' (record)')
                    except Exception: pass
            h += [x for x in ch if f'"{x}' in l]
            if h: print(f'  {p}:{i} {h}\n      {l.strip()[:230]}')
    print(n, 'addresses read')
    V = lambda n, r: D.get(n).read(B[r])
    flat = lambda v: [x for y in v for x in (flat(y) if isinstance(y, list) else [y])] if isinstance(v, list) else [v]
    def show(t, f): print(t + ':', {r: f(r) for r in B})
    show('three SI-DRIVE maps the same', lambda r: len({str(V(f'Requested Torque (Accelerator Pedal) SI-DRIVE {x}', r)) for x in ('Sport', 'Sport Sharp', 'Intelligent')}) == 1)
    show('Torque Limit A = B', lambda r: V('Requested Torque Limit A (Per Gear/Engine Speed)', r) == V('Requested Torque Limit B (Per Gear/Engine Speed)', r))
    show('Cruise = Non-Cruise (base timing, reference, cam, load comp)', lambda r: [V(f'{a} Cruise{b}', r) == V(f'{a} Non-Cruise{b}', r) for a, b in (('Base Timing Primary', ''), ('Base Timing Reference', ' (AVCS related)'), ('Intake Cam Advance Angle', ' (AVCS)'), ('Engine Load Compensation', ' (MP)'))])
    show('base timing = its reference twin', lambda r: V('Base Timing Primary Cruise', r) == V('Base Timing Reference Cruise (AVCS related)', r))
    show('last MAF cell g/s', lambda r: round(flat(V('MAF Sensor Scaling', r))[-1], 1))
    show('highest boost target psi', lambda r: round(max(flat(V('Target Boost_', r))), 2))
    show('highest Max Wastegate Duty', lambda r: round(max(flat(V('Max Wastegate Duty_', r))), 1))
    show('load compensation %, lowest and highest', lambda r: [round(f(flat(V('Engine Load Compensation Cruise (MP)', r)) + flat(V('Engine Load Compensation Non-Cruise (MP)', r))), 2) for f in (min, max)])
    show('highest cam target', lambda r: round(max(flat(V('Intake Cam Advance Angle Cruise (AVCS)', r))), 1))
    show('fine learning load edges', lambda r: [round(x, 2) for x in flat(V('Fine Correction Columns (Load)', r))])
    import struct
    show('extra fuel after a fuel cut 0x0CC410.. (float)', lambda r: [round(x, 3) for x in struct.unpack('>4f', B[r][0xCC410:0xCC420])])
    show('throttle plate maps Cruise = Non-Cruise', lambda r: V('Target Throttle Plate Position Cruise (Requested Torque Ratio)', r) == V('Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)', r))
    show('tables in the highest load comp column x0.01+1', lambda r: [round(1 + x / 100, 3) for x in (min(flat(V('Engine Load Compensation Cruise (MP)', r))), max(flat(V('Engine Load Compensation Cruise (MP)', r))))])
    print('other bytes outside defined tables, 20.19f to', NEW, [hex(i) for i in range(0xA9000, 0xFF000) if B['20.19f'][i] != G[i] and not D.covering(i)])
