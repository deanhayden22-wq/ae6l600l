#!/usr/bin/env python3
"""Row 521: from the rev limit to the last injection in the whole program of 20.19e.  Full pedal, rpm climbs at a fixed rate through 6700 (the rate is the same with and without fuel until the cut shows).  When is the cut flag [7D80] complete, when is the last injector time written, when does fuel come back while rpm falls at 3000 per second?
The cut cell is 0x0CC500 (6700), resume 0x0CC504; fuel also waits for manifold pressure under 0x0CC518 = 1260 mmHg, 9.67 psi (item 435): load 2.0 here stays above it, 0.8 is below.   limiter_to_last_injection.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M
W,K=M.W,M.K
def run(j):
    rate,phase,load=j; st=lambda r:K.state('20.19e',r,load); c=W.Car('20.19e',st(6000),gear=2,force={**M.WARM,0x971C:0,0x9704:0,0x653C:1.,0x6552:1}); c.drive(12000+phase); o={}; t0=c.t; r0=6400.
    def f(_,t):
        if 'full cut' not in o: r=r0+rate*(t-t0)/1000
        else: r=o['rpm at cut']-3*(t-t0-o['full cut'])
        c.state(st(max(5500.,r)))
        if r>=6700 and 'over' not in o: o['over']=t-t0
        b=c.b(0x7D80)&15
        if b and 'first channel' not in o: o['first channel']=t-t0
        if b==15 and 'full cut' not in o: o['full cut']=t-t0; o['rpm at cut']=r
        if 'full cut' in o and not b and 'fuel back' not in o: o['fuel back']=t-t0; o['rpm back']=round(r)
    c.drive(1500,f); return j,o
if __name__=='__main__':
    X={}
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for j,o in p.imap(run,[(r,ph,l) for l in(2.,.8) for r in(1000,2500,5000,10000) for ph in(0,3,7,13)],1): X.setdefault((j[2],j[0]),[]).append(o)
    print('load, rpm per second | ms from 6700 rpm to the first channel off, to all off (least, most of 4) | rpm at the full cut | fuel back at rpm')
    for r,O in X.items():
        g=lambda k:[round(o.get(k,-1)-o.get('over',0)) for o in O]; print(*r,'|',min(g('first channel')),max(g('first channel')),'|',min(g('full cut')),max(g('full cut')),'|',min(round(o.get('rpm at cut',-1)) for o in O),max(round(o.get('rpm at cut',-1)) for o in O),'|',sorted({o.get('rpm back') for o in O},key=str))
