#!/usr/bin/env python3
"""Row 507, second part: the repaired car.  20.19e as it is (code switches untouched), all sensors good, the kept bit of each acting code set as it is left from the last drive.  When does a passing test clear it?  40 s warm idle, 40 s light cruise, 20 s at 3000 / 1.5.   code_bit_after_repair.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import every_stored_code as C,stored_not_failing as Q
M=C.M; W=M.W; K=M.K
def run(q):
    rom=(K.W.M.ROMS if hasattr(K,'W') else W.M.ROMS)['20.19e']; C.ON.update({k:rom[0x9A770+k] for k in range(C.N)}); R=[(k,s,m) for k,(cd,s,m,on) in C.records(rom).items() if C.name(cd)==q and on]
    P=list(C.places()); c=W.Car('20.19e',P[0][1],rom=rom,gear=6,force={0x971C:0,0x9704:0}); c.drive(1500)
    for k,s,m in R: w=c.b(0x3836+2*s)|m; c.e.put(0x3836+2*s,2,w<<8|(w^255))
    t0=c.t; done={}; out=[]
    def f(_,t):
        if t%20: return
        for k,s,m in R:
            if k not in done and not c.b(0x3836+2*s)&m: done[k]=(round((t-t0)/1000,1),where[0])
    for n,st,ms in((P[0][0],P[0][1],40000),(P[1][0],P[1][1],40000),(P[2][0],P[2][1],20000)):
        where=[n]; c.state(st); c.e.set({0x6810:P[1][2] if ms and n!=P[0][0] else 6,0x5FC0:P[1][2] if n!=P[0][0] else 6}); c.drive(ms,f)
    return q,[(k,done.get(k,'not in 100 s')) for k,_,_ in R]
if __name__=='__main__':
    print('code: (record, cleared at s, while)')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for q,r in p.imap(run,[q for q in Q.CODES if q not in('P0131 P0132 P0134 P0506 P0507 P0011 P0021 P0340 P0345'.split())],1): print('%-6s'%q,r,flush=True)
