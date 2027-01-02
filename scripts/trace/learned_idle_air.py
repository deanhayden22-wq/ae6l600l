#!/usr/bin/env python3
"""Row 567: what the learned idle air [8A14] does with air past the throttle, over six minutes of warm idle, and after the hole is closed.   learned_idle_air.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_idle_whole_program as I
def one(x):
    c=I.Idle('20.19e',900.); c.run(16000); c.leak=x; r=[]
    for k in range(6): c.run(60000); n=c.now(); r.append((n['rpm'],n['thr'],n['fb'],round(c.f(0x8A14),2),round(c.f(0x2104),3)))
    c.leak=0.; lo=[9999]
    def each(cc,t): lo[0]=min(lo[0],c.true)
    c.run(20000,each); n=c.now(); return x,r,round(lo[0]),n['rpm'],n['thr'],round(c.f(0x8A14),2)
if __name__=='__main__':
    with Pool(4) as p:
        print('g/s past the throttle | each minute: rpm, throttle %, feedback air, learned air [8A14], zero shift [2104] | hole closed: lowest rpm, then rpm, throttle, learned')
        for x,r,lo,*z in p.imap(one,(0.,1.,1.5,2.5),1): print(x,'|',*r,'|',lo,*z,flush=True)
