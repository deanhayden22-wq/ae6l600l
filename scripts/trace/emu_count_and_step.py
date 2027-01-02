#!/usr/bin/env python3
"""Plan row 1221, item 1221: does the knock counter go up in the same pass as FBKC goes down?  Whole program of 20.19e, steady 3000 rpm at load 1.15, six single knocks half a second apart; then scripts/which_cylinder.py --test on made-up logs."""
import os, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
if __name__ == '__main__':
    import emu_knock_whole_program as K
    c = K.Knock('20.19e', 3000, 1.15); s = K.state('20.19e', 3000, 1.15); c.state(s); c.drive(4000); c.knock = {c.half + 50 * i for i in range(1, 7)}; cnt = []; fb = []; last = [sum(c.b(0x81AD + i) for i in range(4)), c.f(0x81F0)]
    def each(cc, t):
        n, f = sum(cc.b(0x81AD + i) for i in range(4)), cc.f(0x81F0)
        if n > last[0]: cnt.append(t)
        if f < last[1] - .5: fb.append(t)
        last[:] = [n, f]
    c.drive(4000, each); print('     counter up at ms', cnt, '; FBKC down at ms', fb); d = [min(abs(x - y) for y in cnt) for x in fb]; ok = len(fb) > 2 and max(d) <= 40; print('N1', 'PASS' if ok else 'FAIL', f'{len(cnt)} counts, {len(fb)} steps, at most {max(d or [999])} ms apart (one log row = 40 ms)')
    r = subprocess.run([sys.executable, os.path.join(H, '..', 'which_cylinder.py'), '--test'], capture_output=True, text=True); print(r.stdout); ok2 = r.returncode == 0; print('N2', 'PASS' if ok2 else 'FAIL', 'the reader on made-up logs'); print('ALL PASS 2' if ok and ok2 else 'FAIL'); sys.exit(not (ok and ok2))
