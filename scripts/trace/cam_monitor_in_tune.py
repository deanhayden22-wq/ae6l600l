#!/usr/bin/env python3
"""Row 569: do the cam codes P0011 / P0021 still come when a cam does not follow, in 20.19e as in stock?  Cam model of row 289, one cam stuck at the rest stop, 70 s at six steady points.  Codes of the setup itself off.   cam_monitor_in_tune.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_cam_whole_program as CW,clears_after_repair as Q
W=CW.W; PT=((1900,.55),(2400,.8),(2800,1.),(3200,1.6),(3600,2.2),(5000,2.4))
def rom(n):
    Q.recs('P0171'); r=bytearray(W.M.ROMS[n])
    for k,q in Q.C.records(bytes(r)).items():
        if Q.C.name(q[0]) in Q.RIG+['P0616']: r[0x9A770+k]=0
    return bytes(r)
def one(k):
    n,pt,stuck=k; r=rom(n); i=W.Car.__init__; W.Car.__init__=lambda s,a,st,**kw:i(s,a,st,rom=r,**kw)
    try: c=CW.Cam(n,stuck=stuck)
    finally: W.Car.__init__=i
    c.run(12000); c.go(*pt); t0=c.t; on=[0,0,0]; tot=[0]
    def e(cc,t):
        if t%100==0:
            tot[0]+=1
            for j,a in enumerate((0xAC05,0xAC06,0xAC07)): on[j]+=cc.b(a)==1
    c.run(70000,e); z=c.now(); return k,z['target'],z['pos'],[round(100*x/tot[0]) for x in on],sorted({(q,round((t-t0)/1000)) for t,q in c.said(t0) if q in('P0011','P0021','P0016','P0018')})
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        print('program, (rpm, load), cam 1 stuck at | target, angle read | % of the time: allowed, target steady, enough cam work since start | codes at s')
        for k,a,b,o,q in p.imap(one,[(n,pt,s) for pt in PT for n in('stock','20.19e') for s in(0.,)]+[('20.19e',(2800,1.),None)],1): print(*k,'|',a,b,'|',*o,'|',q or 'none',flush=True)
