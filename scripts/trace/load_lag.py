#!/usr/bin/env python3
"""Row 515: the lag of the load the maps use ([63F8] = lag([63E8], k), k = 0x0C3124 / 0x0C3128 = 0.09 per call of 0x01FE46, once per half turn).  20.19e with other k in memory only.
Part 1: load goes from 1.0 to 2.5 in 0.3 s (airflow and pressure together) and later back: delay of [63F8] behind [63E8], timing and fuel factor against k = 1.  Part 2: the full-pedal upshift of after_gear_change.py with the same copies.   load_lag.py [workers]"""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M, after_gear_change as A, emu_editor_limits as R
W,K=M.W,M.K; KS=(.09,.18,.36,1.)
for k in KS:
    b=bytearray(R.ROMS['20.19e']); [b.__setitem__(slice(a,a+4),struct.pack('>f',k)) for a in(0xC3124,0xC3128)]; R.ROMS['k %.2f'%k]=bytes(b)
def step(j):
    k,rpm=j; n='k %.2f'%k; c=W.Car(n,K.state(n,rpm,1.),gear=4,force={**M.WARM,0x971C:0,0x9704:0,0x653C:1.,0x6552:1}); c.drive(45000); t0=c.t; L=[]
    def f(_,t):
        x=t-t0; l=1+1.5*min(1,max(0,x/300)) if x<2000 else 2.5-1.5*min(1,(x-2000)/300); c.state(K.state(n,rpm,l))
        L.append((c.f(0x63E8),c.f(0x63F8),c.f(0x7E90),c.f(0x7310)))
    c.drive(4000,f); return j,L
def when(L,i,lo,hi,up):
    """ms at which column i has done half its way in the window"""
    a,b=L[lo][i],L[hi-1][i]; h=(a+b)/2; return next(t for t in range(lo,hi) if (L[t][i]>=h)==up)
def shift(k): return k,A.run(('k %.2f'%k,4800.,400))[1]
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        X=dict(p.imap(step,[(k,r) for r in(2000,3500,5500) for k in KS],1))
        print('k, rpm | load behind the air at half way, ms: rising, falling | timing against k = 1 while rising: most, mean of 1 s | fuel factor: least, mean of 1 s')
        for (k,r),L in X.items():
            o=X[1.,r]; d=[L[t][2]-o[t][2] for t in range(0,1000)]; e=[L[t][3]-o[t][3] for t in range(0,1000)]
            print('%.2f %d | %d %d | %+.2f %+.2f | %+.3f %+.3f'%(k,r,when(L,1,0,1900,True)-when(L,0,0,1900,True),when(L,1,2000,4000,False)-when(L,0,2000,4000,False),max(d),sum(d)/1000,min(e),sum(e)/1000),flush=True)
        for k,Z in p.imap(shift,KS,1):
            print('\nupshift at 4800 rpm, k %.2f: after the shift (held steady)'%k)
            for w,r,b,v,q in Z: print('  %4d ms %5d rpm %5.1f psi | load %.2f (%.2f) timing %.2f (%.2f) fuel factor %.3f (%.3f)'%(w,r,b,v['load'],q['load'],v['timing'],q['timing'],v['fuel factor'],q['fuel factor']),flush=True)
