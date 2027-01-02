#!/usr/bin/env python3
"""Plan row 797, item 996: the cells of each 20.19g edit with their 20.19f value, for putting one edit back alone.

  B1  the newest 20.19g with all edits of the list put back is 20.19f, byte for byte, but for the checksums      B2  the edits share no byte      Then the lists: rpm x load (or pedal, torque ratio, volts): 20.19g -> 20.19f.      Bins are only read, by commit (fb8cf11).
"""
import glob, os, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import defs
OK = []; E = (('added timing', ('Base Timing Primary Cruise', 'Base Timing Primary Non-Cruise', 'Base Timing Reference Cruise (AVCS related)', 'Base Timing Reference Non-Cruise (AVCS related)')),
              ('more throttle, torque asked for', tuple(f'Requested Torque (Accelerator Pedal) SI-DRIVE {m}' for m in ('Sport', 'Sport Sharp', 'Intelligent'))), ('more throttle, plate', ('Target Throttle Plate Position Cruise (Requested Torque Ratio)', 'Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)')),
              ('less cam', ('Intake Cam Advance Angle Cruise (AVCS)', 'Intake Cam Advance Angle Non-Cruise (AVCS)')), ('airflow curve', ('MAF Sensor Scaling',)), ('earlier fans', ('Radiator Fan Modes A (ECT)', 'Radiator Fan Modes B (ECT)')))
RAW = (('tip-in timing pull halved', (0xD2C9C, 0xD2CA4), 'f'), ('less fuel after a cut', tuple(range(0xCC410, 0xCC420, 4)), 'f'))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


if __name__ == '__main__':
    import struct
    f = open(glob.glob(os.path.join(H, '..', '..', 'rom', '*20.19f.bin'))[0], 'rb').read(); g = subprocess.run(['git', 'show', 'fb8cf11:rom/AE5L600L 20g rev 20.19g.bin'], cwd=H, capture_output=True, check=True).stdout; T = {t.name: t for t in defs.load().tables}; D = {i for i in range(len(f)) if f[i] != g[i]}; done = {}; text = []
    for n, names in E:
        for k, name in enumerate(names):
            t = T[name]; a, b = t.read(f), t.read(g); a, b = ([x if isinstance(x, (list, tuple)) else [x] for x in v] for v in (a, b)); ax = [x.read(g) for x in t.axes]; c = []
            own = {i for i in D if t.address <= i < t.address + len(a) * len(a[0]) * 4}; nxt = min((u.address for u in T.values() if isinstance(u.address, int) and u.address > t.address), default=1 << 20); done[name] = {i for i in own if i < nxt}
            pair = lambda m: str(T[m].read(f)) + str(T[m].read(g))
            if k == 0 or pair(name) != pair(names[0]):
                for i, (r, s) in enumerate(zip(a, b)):
                    for j, (x, y) in enumerate(zip(r, s)):
                        if x != y: c.append((i, j, x, y))
                text.append(f'{n}: {name}' + (f' (and {len(names) - 1} more with the same values)' if k == 0 and all(pair(m) == pair(name) for m in names[1:]) and len(names) > 1 else '') + f', {len(c)} cells')
                lab = lambda v: v if isinstance(v, str) else f'{round(v, 2):g}'
                for i, j, x, y in c: text.append('       ' + (f'{lab(ax[1][i])} x {lab(ax[0][j])}' if len(ax) > 1 else lab(ax[0][max(i, j)])) + f': {y:.2f} -> {x:.2f}')
    for n, ad, _ in RAW: done[n] = {i for o in ad for i in range(o, o + 4) if i in D}; text.append(f'{n}: ' + ', '.join(f'0x{o:06X} {struct.unpack(">f", g[o:o + 4])[0]:.4g} -> {struct.unpack(">f", f[o:o + 4])[0]:.4g}' for o in ad))
    al = set().union(*done.values()); rest = D - al; say('B1', all(i >= 0xFFB80 for i in rest), f'{len(D)} bytes differ, {len(al)} in the edits listed, {len(rest)} left, all in the checksum table at 0x0FFB80 and after'); say('B2', sum(len(v) for v in done.values()) == len(al), 'no byte belongs to two edits'); print('\n'.join(text)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
