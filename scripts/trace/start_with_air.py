#!/usr/bin/env python3
"""Row 566: a start at 20 C coolant with measured air past the throttle, 0, 1.5 and 3 g/s more than the model has.   start_with_air.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_real_start as RS
def one(k):
    x,cool=k; c=RS.Start('20.19e',cool,leak=x); r=[]; top=[0,0]; t0=c.t
    def each(cc,t):
        if c.true>top[0]: top[:]=[round(c.true),t-t0]
    for ms in(2000,3000,5000,10000,20000): c.run(ms,each); n=c.now(); r.append((round((c.t-t0)/1000),n['rpm'],n['target'],n['thr'],n['maf'],n['timing']))
    return k,top,r
if __name__=='__main__':
    with Pool(4) as p:
        print('g/s, coolant C | highest rpm at ms | (s, rpm, target, throttle %, airflow, timing)')
        for k,top,r in p.imap(one,[(x,c) for c in(20.,80.) for x in(0.,1.5,3.)],1): print(*k,'|',*top,'|',*r,flush=True)
