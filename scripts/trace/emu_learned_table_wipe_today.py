#!/usr/bin/env python3
"""Row 419: how often must the engine knock with today's tune (0x0D29EE = 90, 0.72 s) before the learned table is wiped and the timing comes back at once (items 243, 600)?  20.19e, steady 3500 rpm, load 2.2, one knock every 0.25 to 3 s for 20 s.  A wipe = FLKC from -3.8 or lower up by more than 0.3 within 60 ms (the normal way back is 0.25 in 0.72 s); after a wipe the applied value comes back on a ramp, its time to -1 is taken where no knock falls into it.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K
GAP=(250,500,700,1000,1500,2000,2500,3000)
def one(g):
    c=K.Knock('20.19e',3500,2.2); c.hold(0x6354,4,0x42B40000); c.drive(10000); t0=c.t; w=[]; low=[0.,99.]; P=[(0,0.)]; top=c.f(0x7E90)
    back=[None]; t1=[None]
    def f(cc,t):
        v=cc.f(0x828C); low[0]=min(low[0],v); low[1]=min(low[1],cc.f(0x7E90))
        while P and t-P[0][0]>60: P.pop(0)
        if P and min(x[1] for x in P)<=-3.8 and v-min(x[1] for x in P)>.3: w.append(round((t-t0)/1000,2)); P.clear(); t1[0]=t
        if t1[0] and back[0] is None and v>-1.01 and t-t1[0]<g: back[0]=round((t-t1[0])/1000,2); t1[0]=None
        P.append((t,v))
    while c.t-t0<20000: n=c.t; c.hits(1); c.drive(max(1,g-(c.t-n)),f)
    return g,w,low+[back[0]],top,c.terms(),c.b(0x5D07),dict(c.e.bad)
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(one,GAP,1)
    print('a knock every | wipes in 20 s: number, first at, seconds from there to -1 | lowest FLKC, lowest timing (before: as first number) | at the end (FBKC, FLKC, IAM), boost off byte')
    for g,w,low,top,t,b,_ in Z: print('   %.2f s | %2d, %s, %s | %.2f, %.1f (%.1f) | %s %d'%(g/1000,len(w),w[0] if w else '-',low[2],low[0],low[1],top,tuple(round(x,2) for x in t),b))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    R={z[0]:z for z in Z}; say('G0',not any(z[-1] for z in Z),'every function ran'); say('G1',not R[3000][1] and R[3000][2][0]>-1.1,'a knock every 3 s never adds up'); say('G2',all(R[g][1] for g in(500,700,1000,1500,2000)) and not R[3000][1],'a knock every 0.5 to 2 s wipes the table')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
