#!/usr/bin/env python3
"""Row 517: what makes the tests of P0116, P0125, P0111, P0068, P0101, P0245, P0246, P2257 pass, so that the kept bit of item 702 goes?  20.19e, good sensors, the kept bit set.  Each code gets the drive its test asks for by the traces (items 271, 346, 348, 352, 141, 288), as a list of (name, state, seconds, extra);
answers of the driver chip = 0 (good) in the runs marked chip.   clears_after_repair.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import every_stored_code as C,emu_idle_whole_program as I
M=C.M; W=M.W; K=M.K; vt=K.volts
S=lambda rpm,speed,ped,mp,maf:dict(rpm=rpm,speed=speed,pedal=ped,map=mp,maf=maf)
idle=S(800.,0.,.95,240.,1.15); pull=S(2300.,60.,3.2,1000.,2.9); cru=S(2700.,80.,2.,520.,2.3)
DRIVE={'idle only':[('idle',idle,40)],'pull under 2500 rpm':[('pull 2300 rpm, load 1.5',pull,15)],'pull, then idle':[('pull 2300 rpm, load 1.5',pull,15),('idle',idle,15)],'2700 rpm, plate open':[('2700 rpm light',cru,15)],'2700 rpm, then idle':[('2700 rpm light',cru,15),('idle',idle,15)]}
Z={}
J=[('P0068',d,0) for d in('idle only','pull under 2500 rpm','pull, then idle')]+[('P0101',d,0) for d in('idle only','2700 rpm, plate open','2700 rpm, then idle')]+[(q,'idle only',x) for q in('P0245','P0246','P2257') for x in(0,1)]
RIG='P0340 P0345 U0122 P0032 P0462 P0038 P0138 P2089 P2093'.split()
def kept(c,R): return [bool(c.b(0x3836+2*s)&m) for k,s,m in R]
def recs(q):
    rom=W.M.ROMS['20.19e']; C.ON.update({k:rom[0x9A770+k] for k in range(C.N)}); return [(k,s,m) for k,(cd,s,m,on) in C.records(rom).items() if C.name(cd)==q and on]
def setbits(c,R):
    for k,s,m in R: w=c.b(0x3836+2*s)|m; c.e.put(0x3836+2*s,2,w<<8|(w^255))
def run(j):
    q,d,chip=j; R=recs(q); f={0x971C:0,0x9704:0}
    rom=bytearray(W.M.ROMS['20.19e'])      # codes this rig sets by what it does not feed (cams, fuel level, heaters, network) switched off: a stored one blocks other tests (inhibit lists, item 198 on)
    for k,r in C.records(bytes(rom)).items():
        if C.name(r[0]) in RIG: rom[0x9A770+k]=0
    c=W.Car('20.19e',idle,gear=6,force=f,rom=bytes(rom))
    if q=='P0068': c.e.c.flen[0xA574]=1; c.e.c.fval[0xA574]=1; c.e.put(0xA574,1,1)      # its permission byte: needs the learned throttle stop [212C], which this rig does not have
    if chip:
        for a in range(0x97F1,0x9802): c.e.c.flen[a]=1; c.e.c.fval[a]=0; c.e.put(a,1,0)
    c.drive(1500); setbits(c,R); out=None; n=0
    for name,st,sec in DRIVE[d]:
        c.state(st); g=6 if st is idle else 3; c.e.set({0x6810:g,0x5FC0:g})
        for _ in range(sec*10):
            c.drive(100); n+=1
            if out is None and R and not any(kept(c,R)): out=(round(n/10,1),name)
    Z.update({l:None for l in(32,66,102)}); [(c.e.call(0x0582D2,regs={4:l}),Z.__setitem__(l,c.e.c.R[0])) for l in Z]
    return j,dict(Z),out,sorted({x for _,x in c.said(1500)}&{q})
if __name__=='__main__':
    print('code | drive | chip answers good | cleared after s, during | set again')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for (q,d,x),n,o,z in p.imap(run,J,1): print(q,'|',d,'|','yes' if x else 'no','|',o or 'not cleared','|',z,'| lists 32, 66, 102 clear:',*n.values(),flush=True)
