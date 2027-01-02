#!/usr/bin/env python3
"""Row 325: a cold start with fuel that needs 3.5 % more mass (10 % alcohol).  The idle engine of emu_idle_whole_program.py with the exhaust of emu_fuel_learning_maf.py: lambda = air / fuel, seen by the front sensor
once it is hot.  Coolant rises 0.24 C a second as in the coldest logged start.  learned: which learned fuel cells hold +3.4 % before the start: 0 none, 1 the one under 6 g/s, 2 the one for 6 to 23 g/s too.  About 1 minute."""
import os,sys
from collections import deque
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_idle_whole_program import Idle,bits
N='20.19e'; AT=(3,5,10,15,20,25,30,40,50,60)
class Start(Idle):
    def __init__(s,ect,need,hot,learned=0):
        s.ect=ect; s.need=need; s.hot=hot; s.lam=s.cyl=1.; s.pipe=deque(); super().__init__(N,1200.,start=ect)
        for a in(0x316C,0x3174,0x317C,0x3184): s.e.call(0xBDBCC,regs={4:0xFFFF0000|a},fregs={4:.034 if a<0x316C+8*learned else 0.})
        s.hold(0x6552,1,0); s.hold(0x653C,4,bits(1.)); s.hold(0x9709,1,0)
    def go(s,ms,each=None):
        def f(c,t):
            t-=s.t0   # seconds from the end of cranking
            x=s.ect+.00024*t
            if t%100==0:
                for a in(0x6350,0x4144): s.hold(a,4,bits(x))
                s.hold(0x6364,4,bits(s.ect))
            if t==int(s.hot*1000): s.hold(0x6552,1,1)
            pw=s.f(0x7D94); g=max(.02,.28*s.map/255*(1+.41*(s.true-805)/1000))
            s.pipe.append(g*4916*s.f(0x7BC4)*s.need/pw if pw>200 else 1.3)
            while len(s.pipe)>60+1500/(g*s.true/60): s.cyl=s.pipe.popleft(); s.lam+=(s.cyl-s.lam)/60
            if t>=s.hot*1000: s.hold(0x653C,4,bits(max(.7,min(2.,s.lam))))
            if each: each(t)
        s.run(ms,f); return s
def one(k):
    c=Start(*k[:4]); o={}; cl=[None]
    def e(t):
        if cl[0] is None and c.b(0x7448): cl[0]=t/1000
        if t%1000==0 and t//1000 in AT: o[t//1000]=(round(c.lam,3),round(1/c.f(0x7310),3),round(100*(c.f(0x76D4)-1),1),round(100*c.f(0x7878),1),round(c.f(0x77C8),3),round(c.f(0x4144)),round(c.f(0x63C4),1),c.b(0x787F))
    c.go(k[4]*1000,e); return k,o,cl[0],dict(c.e.bad)
if __name__=='__main__':
    J=[(t,n,h,0,60) for t in(0.,20.) for n in(1.,1.035) for h in(12,47)]+[(t,1.035,47,l,30) for l in(1,2) for t in(0.,20.,80.)]
    with Pool(10) as p: R=p.map(one,J,1)
    G={k[:4]:(o,cl) for k,o,cl,_ in R}; ok=[]
    print('coolant at start C, fuel needed, sensor hot s, cells learned | closed loop from s | at s: lambda (commanded) AFC, AFL %, closed loop target, coolant C, airflow g/s, cell')
    for k,o,cl,b in R: print('  ',*k[:4],'|',cl,'|',' | '.join('%d: %.3f (%.3f) %+.1f %+.1f %.3f %d %.1f %d'%(a,*v) for a,v in o.items() if a not in(3,25)))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    less=lambda t,h,a,l=0: round(100*(G[t,1.035,h,l][0][a][0]/G[t,1.,h,0][0][a][0]-1),1)
    say('C0',not any(r[3] for r in R),'every function ran')
    d={(t,h):{a:less(t,h,a) for a in AT if a<=60} for t in(0.,20.) for h in(12,47)}
    say('C1',all(3.3<v<3.7 for (t,h),x in d.items() for a,v in x.items() if a<=G[t,1.,h,0][1]),'until closed loop starts the whole 3.5 %% is missing; leaner by %% at s: %s'%(d,))
    say('C2',all(abs(v)<.5 for (t,h),x in d.items() for a,v in x.items() if a>=G[t,1.,h,0][1]+4),'from 4 s after closed loop starts the mixture is the same')
    say('C3',all(G[t,1.035,12,0][1]==G[t,1.,12,0][1] for t in(0.,20.)) and max(v[0] for k,(o,cl) in G.items() if k[0]<30 for a,v in o.items() if a<=(cl or 99))<1,'closed loop starts at the same second; lambda stays under 1 all the time')
    z={(t,l):(G[t,1.035,47,l][0][10][3],less(t,47,10,l) if t<30 else None,G[t,1.035,47,l][0][10][6]) for t in(0.,20.,80.) for l in(1,2)}
    say('C4',all(z[t,1][0]==0 and z[t,1][1]>3.3 and z[t,2][0]==3.4 and abs(z[t,2][1])<.5 and z[t,1][2]>6 for t in(0.,20.)) and z[80.,1][0]==3.4,'(coolant, cells learned): applied AFL %%, leaner by %%, airflow at 10 s: %s'%(z,))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
