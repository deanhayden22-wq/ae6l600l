#!/usr/bin/env python3
"""Row 519: a cold start with and without the cold-start timing retard [7FBC] (item 464), 20.19e with real cranking and the engine model of row 288.  The retard is held at 0, or at half of what the program wanted in the normal run, for 60 s.
Idle speed, timing, plate, airflow, the P050E value and limit (item 707) and every code.   start_without_retard.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_real_start as E
SEC=(3,6,10,13,15,20,30,45,60)
def run(j):
    cool,share,ref=j; c=E.Start(start=cool); L=[]; o={}; t0=c.t
    def f(_,t):
        x=t-t0
        if share is None: L.append(c.f(0x7FBC))
        else: c.hold(0x7FBC,4,E.I.bits(share*ref[min(x-1,len(ref)-1)]))
        if x%1000==0 and x//1000 in SEC: o[x//1000]=(round(c.true),round(c.f(0x7E90),1),round(c.f(0x62DC)/.84,1),round(c.maf,1),round(c.f(0x7FBC),1),round(c.f(0x6BC4),1),round(c.f(0x6BCC),1),round(c.f(0x63D4)))
    c.run(60500,f); return (cool,share),o,L,c.said(t0)
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        N=p.map(run,[(t,None,None) for t in(5.,20.,40.)],1); R=p.map(run,[(k[0],s,L) for k,_,L,_ in N for s in(0.,.5)],1)
    for k,o,_,said in sorted(N+R,key=lambda r:(r[0][0],-1 if r[0][1] is None else r[0][1])):
        print('\nstart at %d C, retard %s | codes %s'%(k[0],'as it is' if k[1] is None else '%d %%'%(100*k[1]),sorted({c for _,c in said}))); print('   s: rpm, timing, throttle %, airflow g/s, retard wanted, P050E value, limit, grams of air')
        for s in SEC: print('  %3d:'%s,*o[s])
