#!/usr/bin/env python3
"""Row 1712: a cam that hangs at 5 degrees off rest sets no code (item 1603).  What else shows it?  Whole program 20.19e with the cam model of item 289.
  drive  steady points, same rpm and load: the cams follow / cam 1 hangs at 5 / both hang at 5.  Timing, injector time, wastegate duty, throttle, torque; and the other cam's angle [9168], which is what "avcs" logs
  idle   pedal released, one cam hanging at 0, 3, 5, 8, 12 and 20 degrees: idle target
stuck_cam_signs.py drive|idle [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_cam_whole_program as CW
E='20.19e'
class Hang(CW.Cam):
    """at = angle the cam hangs at (it neither goes back to rest nor on), which = (0,), (1,) or (0, 1)"""
    def __init__(s,at,which,**k): s.at=at; s.which=which; super().__init__(E,**k)
    def cams(s,t=0):
        for i in s.which: s.adv[i]=s.at
        keep=list(s.adv); super().cams(t)
        for i in s.which:
            s.adv[i]=s.at
            for b in(0x44D4,0x44C4): s.hold(b+4*i,4,CW.bits(CW.REST+s.at))
OUT=(('timing',0x7E90),('injector time',0x7D94),('wastegate duty',0x5C98),('load',0x63F8),('throttle target',0x8434),('torque',0x85E4))
def drive(k):
    rpm,load,at,which=k; c=Hang(at,which); c.run(12000); CW.idle(c,2500); c.go(rpm,load); t0=c.t; low=[99.,0,0,0]; was=[0]; val={n:[] for n,_ in OUT}
    def e(cc,x):
        if x-t0>3000:
            a=c.f(0x9168); low[0]=min(low[0],a); low[3]=max(low[3],a)
            d=a<3
            if d and not was[0]: low[1]+=1
            was[0]=d; low[2]+=d
            if x%50==0:
                for n,q in OUT: val[n].append(c.f(q))
    c.run(28000,e); n=c.now(); return k,n['target'],[round(x,1) for x in low],{n:(round(min(v),2),round(max(v),2)) for n,v in val.items()},sorted({q for t,q in c.said(t0) if q in('P0011','P0021','P0016','P0018')})
def idle(at):
    c=Hang(at,(0,)); c.run(12000); CW.idle(c,20000); return at,round(c.f(0x8968)),round(c.f(0x895C)),round(c.f(0x896C),2),c.b(0x8993)
if __name__=='__main__':
    w=sys.argv[1]; n=int(sys.argv[2]) if len(sys.argv)>2 else 5
    if w=='drive': J=[(r,l,a,q) for r,l in((2400,.8),(3200,1.6)) for a,q in((0.,()),(5.,(0,)),(5.,(0,1)))]
    else: J=[0.,3.,5.,8.,12.,20.]
    with Pool(n) as p: R=p.map({'drive':drive,'idle':idle}[w],J,1)
    if w=='drive':
        print('rpm, load, hangs at, which cams | target | logged cam [9168]: lowest, times under 3, ms under 3, highest (3 to 28 s after the pedal goes down) | lowest and highest of each output | codes')
        for k,t,l,v,q in R: print(*k,'|',t,'|',*l,'|',', '.join('%s %g to %g'%(a,*b) for a,b in v.items()),'|',q or 'none')
    else:
        print('cam hangs at | idle floor by cams [8968] | idle target [895C] | angle used [896C] | flag [8993]')
        for r in R: print(*r,sep=' | ')
