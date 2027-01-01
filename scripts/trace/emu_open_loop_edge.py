#!/usr/bin/env python3
"""Row 304: where closed loop ends and starts again when load moves slowly at a fixed speed, and what a small wobble of load does there."""
import os,sys,math,struct
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,emu_editor_limits as M,rom_checksum
from emu_cold_engine_pull import st
def car(n,rpm,load,delay=None):
    rom=None
    if delay is not None: rom=bytearray(M.ROMS[n]); rom[0xCBC62:0xCBC64]=struct.pack('>H',delay); rom=bytes(rom_checksum.fix(rom))
    c=W.Car(n,st(n,rpm,load,1.6,rpm/30),force={0x6354:90.},**({'rom':rom} if rom else {}))
    for a,l,v in((0x36E8,2,0x01FE),(0x6552,1,1),(0x653C,4,0x3F800000)): c.e.c.flen[a]=l; c.e.c.fval[a]=v; c.e.put(a,l,v)
    c.drive(48000); return c
def edge(k):
    n,rpm,d=k; c=car(n,rpm,.6,d); t0=c.t; o=[]; was=[None]
    def f(_,t):
        e=(t-t0)/1000
        if t%20==0: c.state(st(n,rpm,.6+.06*e if e<14 else 1.44-.06*(e-14),1.6,rpm/30))
        cl=c.b(0x7448)
        if cl!=was[0] and was[0] is not None: o.append((round(e,2),cl,round(c.f(0x63F8),3),round(14.7/c.f(0x7310),2)))
        was[0]=cl
    c.drive(28000,f); up=[x for x in o if x[1]==0]; dn=[x for x in o if x[1]==1]
    return k,dict(up=up[0][2] if up else None,down=dn[-1][2] if dn else None,hops=len(up)),dict(c.e.bad)
def wobble(k):
    n,rpm,mid,amp,d=k; c=car(n,rpm,mid-amp,d); t0=c.t; was=[None]; N=[0]; op=[0]; F=[]
    def f(_,t):
        if t%20==0: c.state(st(n,rpm,mid+amp*math.sin((t-t0)*2*math.pi/2000),1.6,rpm/30))
        cl=c.b(0x7448); N[0]+=was[0]==1 and cl==0; was[0]=cl; op[0]+=cl==0
        if t%50==0: F.append(14.7/c.f(0x7310))
    c.drive(20000,f); return k,dict(hops_per_min=N[0]*3,open=round(op[0]/200),afr=(round(min(F),2),round(max(F),2))),dict(c.e.bad)
def stab(k):
    """load .6 to `to` in 0.3 s: ms until closed loop ends, until the fuel is within 0.2 AFR of its end value"""
    n,rpm,to,d=k; c=car(n,rpm,.6,d); t0=c.t; L=[]
    def f(_,t):
        e=t-t0
        if e%20==0: w=min(1.,e/300); c.state(st(n,rpm,.6+(to-.6)*w,1.6+2.8*w*(to>2),rpm/30))
        L.append((e,c.b(0x7448),14.7/c.f(0x7310)))
    c.drive(8000,f); end=L[-1][2]; last=max([x[0] for x in L if x[2]>end+.2],default=0); o=next((x[0] for x in L if not x[1]),None)
    return k,dict(open_ms=o,rich_ms=last,end=round(end,2)),dict(c.e.bad)
def job(j): return j[0](j[1])
RPM=(2000.,2500.,3000.,3500.); D=(None,30,60,125)
if __name__=='__main__':
    E=[('20.19e',r,None) for r in RPM]+[('20.19c',2500.,None),('stock',2500.,None)]; Wb=[('20.19e',2500.,1.,a,d) for a in(.02,.06) for d in D]; Sb=[('20.19e',r,to,d) for r,to in((3000.,1.2),(3000.,2.4)) for d in D]+[('stock',3000.,2.4,None)]
    with Pool(8) as p: Z=p.map(job,[(edge,k) for k in E]+[(wobble,k) for k in Wb]+[(stab,k) for k in Sb],1)
    R={(len(k),)+k:r for k,r,_ in Z}; bad=[b for _,_,b in Z if b]
    print('load goes 0.6 to 1.44 and back in 28 s: rom, rpm | load where closed loop ends, load where it starts again, number of times')
    for k in E: print('  ',k[0],k[1],'|',*R[(3,)+k].values())
    print('20.19e, 2500 rpm, load 1.0 with a wobble every 2 s: +- load, delay word 0x0CBC62 | hops per minute, % open loop, commanded AFR from, to')
    for k in Wb: print('  ',k[3],'0 (as is)' if k[4] is None else k[4],'|',*R[(5,)+k].values())
    print('load from 0.6 up in 0.3 s: rom, rpm, load, delay word | ms until closed loop ends, ms until within 0.2 AFR of the end value, end value')
    for k in Sb: print('  ',k[0],k[1],k[2],'as is' if k[3] is None else k[3],'|',*R[(4,)+k].values())
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    e=lambda n,r:R[3,n,r,None]; w=lambda a,d:R[5,'20.19e',2500.,1.,a,d]
    say('E0',not bad,'every function ran')
    say('E1',all(abs(e('20.19e',r)['up']-e('20.19e',r)['down'])<.01 for r in RPM),'no hysteresis: closed loop ends and starts again at the same load')
    say('E2',all(abs(e('20.19e',r)['up']-l)<.06 for r,l in((2000.,1.11),(2500.,1.0),(3000.,.89),(3500.,.82))),'the load where it ends is within 0.06 of the middle load of the logged hops at 2000, 2500, 3000, 3500 rpm')
    say('E3',w(.06,None)['hops_per_min']>20 and w(.02,None)['hops_per_min']==0,'a wobble of 0.06 load at the edge gives a hop every time')
    say('E4',e('stock',2500.)['up'] is None and all(w(.06,d)['hops_per_min']==0 for d in D[1:]),'stock (delay word 750) and the tune with a delay word of 30 or more do not hop')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
