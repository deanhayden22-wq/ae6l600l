#!/usr/bin/env python3
"""Row 518: a repaired car is started (real cranking, emu_real_start.py) with the kept bit of one code still set.  How long after the first turn of the starter does the passing test clear it?  Coolant 20 C and 80 C, 40 s of idle.   trusted_after_key_on.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_real_start as E,clears_after_repair as Q
CODES='P0327 P0328 P0117 P0118 P0112 P0113 P0107 P0108 P0102 P0103 P0244 P2017 P2022'.split()
def run(j):
    q,cool=j; c=E.Start(start=cool); R=Q.recs(q); Q.setbits(c,R); o=[None]; t0=c.t
    def f(_,t):
        if o[0] is None and not any(Q.kept(c,R)): o[0]=t-t0
    c.run(20000,f); return j,o[0],round(c.true)
if __name__=='__main__':
    print('code, coolant C | ms from the first turn of the starter (the engine runs from 1200) | rpm at the end')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for j,o,r in p.imap(run,[(q,t) for t in(20.,80.) for q in CODES],1): print(*j,'|',o,'|',r,flush=True)
