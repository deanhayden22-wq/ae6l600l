#!/usr/bin/env python3
"""Row 536: one dead cylinder: (1) idle with three cylinders, engine model of row 288 with 3/4 of the torque; (2) P0171 in the running program, engine model of row 287, with the codes this setup itself sets switched off; (3) the misfire limit table 0x0ABC1C against 100 misfires of 400 firings.
dead_cylinder_idle_codes.py [workers]"""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_idle_whole_program as I,emu_fuel_learning_maf as F,clears_after_repair as Q,one_cylinder_missing as O
class Three(I.Idle):
    """a dead cylinder = a brake of a quarter of the torque the four would make"""
    part=0.
    def engine(s,x=0.):
        g=s.q[0]; t=s.f(0x7E90); s.load=s.part*190*g*max(0,1-.00045*(30-t)**2); super().engine(x)
def idle(part):
    c=Three('20.19e',900.); c.run(16000); a=(round(c.true),round(c.f(0x7E90),1),round(c.f(0x62DC)/.84,2),round(c.maf,2)); c.part=part; lo=[9e9]; o=[]; t0=c.t
    def f(cc,t):
        lo[0]=min(lo[0],cc.true)
        if t-t0 in(1000,3000,10000,30000): o.append(((t-t0)//1000,round(cc.true),round(cc.f(0x7E90),1),round(cc.f(0x62DC)/.84,2),round(cc.maf,2)))
    c.run(30001,f); return a,round(lo[0]),o
class Clean(F.Fuel):
    """Fuel with the codes of this setup switched off (they block other tests)"""
    def __init__(s,*a,**k):
        Q.recs('P0171'); r=bytearray(F.W.M.ROMS['20.19e'])
        for n,q in Q.C.records(bytes(r)).items():
            if Q.C.name(q[0]) in Q.RIG+['P0616']: r[0x9A770+n]=0
        s.r=bytes(r); i=F.W.Car.__init__
        def init(z,name,st,**kw): i(z,name,st,rom=s.r,force={0x971C:0,0x9704:0},**kw)
        F.W.Car.__init__=init
        try: super().__init__(*a,**k)
        finally: F.W.Car.__init__=i
def lean(k):
    at,part=k; c=Clean('20.19e',*O.AT[at]).warm(); c.run(8000); c.flex*=part; t0=c.t; o=[]
    for s in range(20):
        c.run(10000); a,b=c.trims(); q=[(round(t/1000),x) for t,x in c.said(t0)]
        if s in(2,5,8,11,14,17,19) or q: o.append(((s+1)*10,round(a,1),round(b,1),round(c.f(0x97B4),3),[x for x in q if x[1] in('P0171','P0172')][:1],c.b(0x7884)))
        if any(x[1]=='P0171' for x in q): break
    return k,o,sorted({x for _,x in c.said(0)})
def limits():
    C=F.W.M.ROMS['20.19e']; p=struct.unpack('>HH',C[0xABC1C:0xABC20]); q=struct.unpack('>III',C[0xABC20:0xABC2C]); xs=struct.unpack('>%df'%p[0],C[q[0]:q[0]+4*p[0]]); ys=struct.unpack('>%df'%p[1],C[q[1]:q[1]+4*p[1]])
    return xs,ys,[[C[q[2]+j*p[0]+i] for i in range(p[0])] for j in range(p[1])]
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        A=p.map_async(idle,[0.,.25],1); B=p.map_async(lean,[(a,4/3) for a in O.AT],1); print('IDLE (before; lowest rpm; then s, rpm, timing, plate %, airflow g/s)')
        for n,r in zip(('all four','three'),A.get()): print(' ',n,r)
        print('LEAN CODE: s, AFC, AFL, total correction [97B4], first P0171 (s), learning on')
        for k,o,q in B.get(): print(' ',k[0],*('\n     %s'%(x,) for x in o),'\n      all codes',q)
    xs,ys,t=limits(); print('MISFIRE LIMIT per 400 firings (200 turns); load across',*('%.2f'%x for x in xs))
    for y,r in zip(ys,t): print('  %5.0f rpm, 200 turns = %4.1f s |'%(y,12000/max(y,1)),*r)
