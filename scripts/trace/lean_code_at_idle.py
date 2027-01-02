#!/usr/bin/env python3
"""Row 540: P0171 at idle.  The limits over airflow (0x0AB56C lean, 0x0AB580 rich), and the running program at idle air with the mixture 33, 40 and 45 % lean and 30 and 38 % rich (setup of row 536).   lean_code_at_idle.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import desc_types as T,dead_cylinder_idle_codes as D
def one(part):
    c=D.Clean('20.19e',850,.25).warm(); c.run(8000); c.flex*=part; t0=c.t; o=None; top=0
    for s in range(150):
        c.run(1000); q=[(round((t-t0)/1000),x) for t,x in c.said(0) if t>=t0 and x in('P0171','P0172')]
        if q: o=q[0]; break
    a,b=c.trims(); return part,s+1,round(a,1),round(b,1),round(c.f(0x97B4),3),o,round(850*.25/60,2)
if __name__=='__main__':
    r=D.F.W.M.ROMS['20.19e']
    for n,a in(('lean',0xAB56C),('rich',0xAB580)): t=T.read_table(r,a); print(n,'limit of the total correction by airflow g/s:',', '.join('%.1f: %.3f'%x for x in zip(t['axes']['x'],t['values'])))
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for x in p.imap(one,(4/3,1.40,1.45,.70,.62),1): print('fuel needed x %.2f: after %d s AFC %+.1f AFL %+.1f total %.3f, code %s (airflow %.2f g/s)'%x,flush=True)
