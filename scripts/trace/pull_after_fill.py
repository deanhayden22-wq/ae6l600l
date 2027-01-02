#!/usr/bin/env python3
"""Row 511: a fill with another fuel, then a pull at 3300 / 1.5 after 0 to 120 s of cruise, once at 28 g/s and once at 43 g/s (the learned cell for over 40 g/s is the one a pull reads).  20.19e, engine model of item 480.   pull_after_fill.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as FL
def run(k):
    flex,sec,g=k; c=FL.Fuel('20.19e',2800,.6).warm(); c.hold(0x6354,4,0); c.run(60000); c.flex*=flex
    if sec:
        if g==43: c.go(4000,.65)
        c.run(sec*1000)
    c.go(3300,1.5); L=[]; c.run(5000,lambda cc,t:L.append(cc.out)); return k,c.trims()[1],14.7*c.lam,14.7*max(L[500:]),c.learned()
if __name__=='__main__':
    J=[(f,s,g) for f in(1.04,1.08,1.25,.96) for g,T in((28,(0,120)),(43,(5,10,20,40,80,160))) for s in T]
    print('fuel needed x, s of cruise before the pull, at g/s | AFL %, mixture after 5 s (x 14.7), leanest after 0.5 s, learned cells %')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for k,*r in p.imap(run,J,1): print(*k,'| %+.1f  %.2f  %.2f  %s'%tuple(r),flush=True)
