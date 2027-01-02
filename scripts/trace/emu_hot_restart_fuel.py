#!/usr/bin/env python3
"""Row 489, second part: how rich is a restart against coolant temperature, stock and 20.19e, and which after-start term makes it?  Real start (emu_real_start.py).  [7310] mixture factor, [7354] and [7374] the two after-start terms, [7A14]."""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from multiprocessing import Pool
import emu_real_start as R
SEC=(2,5,10,20)
def go(k):
    n,cool=k; c=R.Start(n,start=float(cool)); o={}
    def f(cc,t):
        s=(t-c.t00-1200)/1000
        if s in SEC: o[int(s)]=(14.7/max(.3,cc.f(0x7310)),cc.f(0x7354),cc.f(0x7374),cc.f(0x7A14))
    c.run(1200); c.run(SEC[-1]*1000+1,f); return k,o
if __name__=='__main__':
    C=(40,60,70,75,80,85,90,95,100)
    with Pool(4) as p: T=dict(p.imap_unordered(go,[(n,c) for n in('stock','20.19e') for c in C],1))
    for n in('stock','20.19e'):
        print(n,': commanded mixture 2, 5, 10, 20 s after the start; the terms at 2 s: [7354], [7374], [7A14]')
        for c in C: o=T[n,c]; print('  %3d C (%3d F)  '%(c,c*1.8+32),' '.join('%5.1f'%o[s][0] for s in SEC),'   ','%.3f %.3f %.3f'%o[2][1:])
