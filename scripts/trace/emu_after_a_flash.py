#!/usr/bin/env python3
"""Row 293: kept memory empty (as after a flash): when is the cam zero learned, and what do the cams do until then?  Cam model of emu_cam_whole_program.py; true rest position chosen per run."""
import os,sys
from multiprocessing import Pool
sys.path[:0]=[os.path.dirname(os.path.abspath(__file__)),os.path.join(os.path.dirname(os.path.abspath(__file__)),'..')]
import emu_cam_whole_program as X
from emu_cam_whole_program import Cam,bits,state
def fresh(name,rest,cool,rpm):
    X.REST=rest; c=Cam(name)
    for a in(0x36E8,0x36D8,0x36E0): c.e.c.flen[a]=0
    c.e.put(0x36E8,2,0); c.e.put(0x36D8,4,bits(30.)); c.e.put(0x36E0,4,bits(30.)); warm(c,cool); idle(c,rpm); return c
def warm(c,v):
    for a in(0x6350,0x4144): c.hold(a,4,bits(v))
def idle(c,rpm): s=state(c.name,rpm,.28); s.update(pedal=.95,speed=0.); c.state(s)
now=lambda c: (c.u16(0x36E8)>>8,round(c.f(0x36D8),1),round(c.f(0x9164),1))
def ladder(k):
    """fast idle coming down while warming up, as on a cold start"""
    name,rest=k; c=fresh(name,rest,40.,1300.); c.run(16000); o=[]
    for rpm,t in((1300.,45.),(1300.,62.),(1110.,62.),(1090.,62.)): warm(c,t); idle(c,rpm); c.run(12000 if (rpm,t)==(1300.,62.) else 4000); o.append(now(c))   # 10 s above 50 C are needed first
    return k,o
def cool(k):
    name,t=k; c=fresh(name,20.,t,800.); c.run(20000); return k,now(c)[0]
def drive(k):
    """driven off without a warm idle; then one idle; then driven again"""
    name,=k; c=fresh(name,20.,90.,1300.); c.run(12000); c.go(2500.,1.); c.run(20000); a=(now(c)[0],round(c.f(0x9244),1),round(c.f(0x9164),1),round(c.f(0x91C4),1))
    idle(c,800.); t0=c.t; t=[None]
    def e(cc,x):
        if t[0] is None and c.u16(0x36E8)>>8: t[0]=x-t0
    c.run(5000,e); c.go(2500.,1.); c.run(4000); return k,a,t[0],(now(c)[0],round(c.f(0x9244),1),round(c.f(0x9164),1),round(c.f(0x91C4),1))
def go(j): return j[0](j[1])
if __name__=='__main__':
    T=('20.19e','20.19c','stock'); J=[(ladder,(n,r)) for n in T for r in(20.,33.5,36.)]+[(cool,(n,t)) for n in T for t in(49.,51.,99.,101.)]+[(drive,(n,)) for n in T]
    with Pool(8) as p: R=dict(zip([(j[0].__name__,)+j[1] for j in J],p.map(go,J,1)))
    ok=N=0
    def say(n,good,txt):
        global ok,N
        N+=1; ok+=bool(good); print(n,'PASS' if good else 'FAIL',txt)
    print('idle steps: 1300 rpm at 45 C, 1300 at 62, 1110 at 62, 1090 at 62: (learned, zero deg, cam reading deg)')
    for k,v in R.items():
        if k[0]=='ladder': print('  ',k[1],'true rest',k[2],*v[1])
    L=[(k,v[1]) for k,v in R.items() if k[0]=='ladder']
    say('F1',all([x[0] for x in o]==[0,0,0,1] for _,o in L),'the zero is learned only when idle speed falls under 1100 rpm')
    say('F2',all(abs(o[2][2]-max(0,k[2]-30))<.3 and o[3][2]<.4 for k,o in L),'before that the cam reads its true rest position less 30 (never under 0), after it 0')
    C={k[1:]:v[1] for k,v in R.items() if k[0]=='cool'}; say('F3',all(C[n,t]==int(50<t<100) for n in T for t in(49.,51.,99.,101.)),f'coolant window: learned at 49, 51, 99, 101 C: {[C[T[0],t] for t in(49.,51.,99.,101.)]}')
    D={k[1]:v for k,v in R.items() if k[0]=='drive'}
    for n in T: print('  ',n,'driven off unlearned (learned, target, cam, duty)',D[n][1],'| learned ms after the idle begins',D[n][2],'| driven again',D[n][3])
    say('F4',all(D[n][1][0]==0 and D[n][1][1]>5 and D[n][1][2]==0 and D[n][2] and D[n][2]<=3000 and abs(D[n][3][2]-D[n][3][1])<1 for n in T),'without the warm idle the cams stay parked for the whole drive; one short idle frees them')
    print('ALL PASS' if ok==N else 'FAIL',N)
