#!/usr/bin/env python3
"""Row 289: cam timing in the whole program.  A small cam model answers the valve duty; the angle goes back in as the measured cam angle, once per crank turn."""
import os,struct,sys
from multiprocessing import Pool
sys.path[:0]=[os.path.dirname(os.path.abspath(__file__)),os.path.join(os.path.dirname(os.path.abspath(__file__)),'..')]
import whole_car as W
from emu_knock_whole_program import volts,state
bits=lambda v: struct.unpack('>I',struct.pack('>f',v))[0]
REST=20.
class Cam(W.Car):
    """Cam model: speed = K deg/s per % of duty away from the true hold duty, at most VMAX; angle 0..45 above the rest stop."""
    def __init__(s,name='20.19e',rpm=2500.,load=1.0,K=8.,VMAX=150.,true=40.,stuck=None):
        s.adv=[0.,0.]; s.turn=[0.,.5]; s.K=K; s.VMAX=VMAX; s.th=true; s.stuck=stuck; s.name=name; s.log=[]; s.on=False
        super().__init__(name,state(name,rpm,load))
        for a,n,v in((0x6354,4,bits(90.)),(0x36E8,2,0x01FE),(0x36D8,4,bits(REST)),(0x36E0,4,bits(REST)),(0x971B,1,0),(0x971F,1,0),(0x9709,1,0)): s.hold(a,n,v)
    def hold(s,a,n,v): s.e.c.flen[a]=n; s.e.c.fval[a]=v; s.e.put(a,n,v)
    def cams(s,t=0):
        for i in(0,1):
            d=s.f(0x91C4+4*i); v=max(-s.VMAX,min(s.VMAX,s.K*(d-s.th))); s.adv[i]=max(0.,min(45.,s.adv[i]+v*.001))
            if s.stuck is not None and i==0: s.adv[0]=min(s.adv[0],s.stuck)
            for b in(0x44D4,0x44C4): s.hold(b+4*i,4,bits(REST+s.adv[i]))
            s.turn[i]+=s.rpm/60000
            if s.turn[i]>=1: s.turn[i]-=1; s.e.call(0x061850,regs={4:i})
    def run(s,ms,each=None):
        def f(c,t):
            s.cams()
            if each: each(c,t)
        s.drive(ms,f); return s
    def go(s,rpm,load): s.state(state(s.name,rpm,load))
    def now(s): return dict(t=s.t,rpm=round(s.f(0x6624)),load=round(s.f(0x63F8),2),target=round(s.f(0x9244),2),pos=round(s.f(0x9164),2),true=round(s.adv[0],2),duty=round(s.f(0x91C4),1),hold=round(s.f(0x9288),2),active=s.b(0x91F9),w=round(s.f(0x90A8),2),latch=s.b(0x9128),timing=round(s.f(0x7E90),1))

E='20.19e'
def idle(c,ms): s=state(c.name,800.,.28); s.update(pedal=.95,speed=0.); c.state(s); c.run(ms)
def steady(k):
    name,rpm,load,true=k; c=Cam(name,true=true); c.run(12000); c.go(rpm,load); t0=c.t; t=[None]
    def e(cc,x):
        if x-t0>300 and abs(c.f(0x9244)-c.adv[0])<1:
            if t[0] is None: t[0]=x-t0
        else: t[0]=None
    c.run(8000,e); n=c.now(); return k,t[0],n['target'],n['true'],n['duty'],n['hold'],n['latch']
def short(k):
    stuck,sec=k; c=Cam(E,stuck=stuck); c.run(12000); idle(c,2500); c.go(3000.,2.2); t0=c.t; ev=[]; last=[0]; out=[None]
    def e(cc,x):
        if c.b(0x9128)!=last[0]: last[0]=c.b(0x9128); ev.append((x-t0,last[0]))
        if x-t0==5000: out[0]=(round(c.f(0x7E90),1),round(c.f(0x7D94)),round(c.f(0x5C98),1))
    c.run(sec*1000,e); n=c.now(); return stuck,ev,out[0],n['target'],n['pos'],n['duty'],[x[1] for x in c.said(t0) if x[1] in('P0011','P0021')]
def away(true):
    c=Cam(E,true=true); c.run(12000); idle(c,20000); b=c.now(); s=state(E,1800.,.5); s.update(speed=2.); c.state(s); t0=c.t; ev=[None]*3
    def e(cc,x):
        for i,q in enumerate((c.f(0x9244)>3,c.f(0x91C4)>c.f(0x9288)+1,c.adv[0]>c.f(0x9244)-3 and x-t0>100)):
            if ev[i] is None and q: ev[i]=x-t0
    c.run(5000,e); return true,b['hold'],ev
def pull(V):
    c=Cam(E,VMAX=V); c.run(14000); w=0; o=[]
    for i in range(40): c.go(2500+i*75,min(2.4,1+i*.1)); c.run(100); n=c.now(); w=max(w,n['target']-n['pos']); o.append((2500+i*75,n['target'],n['pos'],n['timing']))
    return V,round(w,1),o[6],o[12],o[25],o[39]
def go(j): return j[0](j[1])
if __name__=='__main__':
    ok=N=0
    def say(n,good,txt):
        global ok,N; N+=1; ok+=bool(good); print(n,'PASS' if good else 'FAIL',txt)
    A=[(steady,(E,r,l,40.)) for r,l in((2000.,.5),(3000.,2.2),(4000.,2.4),(5000.,2.3),(6500.,2.))]+[(steady,('stock',r,l,40.)) for r,l in((2000.,.5),(3000.,2.2),(4000.,2.4))]+[(steady,(E,3000.,2.2,t)) for t in(34.,46.,50.)]
    B=[(short,(s,30)) for s in(None,27.5,26.,15.,0.)]; D=[(away,t) for t in(40.,44.,47.)]; P=[(pull,v) for v in(150.,20.,10.)]
    with Pool(9) as p: R=p.map(go,A+B+D+P,1)
    a,b,d,q=R[:11],R[11:16],R[16:19],R[19:]
    print('   steady: rom, rpm, load, true hold duty | ms to within 1 deg | after 8 s: target, cam, duty, learned hold duty, latch'); [print('  ',*x) for x in a]
    print('   cam that cannot pass an angle, 3000 rpm, load 2.2: limit | latch [9128] changes (ms, value) | timing, injector time, wastegate duty at 5 s | after 30 s: target, cam, duty, codes'); [print('  ',*x) for x in b]
    print('   pulling away after 20 s of idle: true hold duty | learned | ms to target > 3, valve duty up, cam within 3 deg of target'); [print('  ',*x) for x in d]
    print('   pull 2500 to 5425 rpm in 4 s: cam speed limit deg/s | largest shortfall | (rpm, target, cam, timing)'); [print('  ',*x) for x in q]
    say('W1',all(abs(x[2]-x[3])<.8 for x in a),'the cam ends within 0.8 deg of its map, also with a hold duty that is not 40 %')
    say('W2',not b[0][1] and not b[1][1] and all(x[1] for x in b[2:]),'the shortfall latch: not at 2.4 deg, yes from 3.9 deg on')
    say('W3',len({x[2] for x in b})==1,f'timing, fuel and boost duty do not notice a cam that is short: {b[0][2]}')
    say('W4',all(x[2][1]<100 for x in d) and d[2][2][2]>2*d[0][2][2],'pulling away: the valve is driven within 0.1 s; a wrong hold duty makes the cam late')
    print('ALL PASS' if ok==N else 'NOT ALL',ok)
