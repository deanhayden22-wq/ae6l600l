#!/usr/bin/env python3
"""Row 295: thinner air (outside pressure 14.7 to 10.9 psi, sea level to about 2500 m) in the whole program: full pedal with the turbo model of emu_boost_loop_whole_program.py, and idle and cruise."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,emu_boost_loop_whole_program as B
from emu_knock_whole_program import volts
AIR=(14.7,14.0,13.5,13.0,12.2,11.5,10.9); HIGH={14.7:0,14.0:400,13.5:700,13.0:1000,12.2:1550,11.5:2050,10.9:2500}; T=('20.19c','20.19e','stock')
ST={'idle':(800.,.26,.95,0.),'cruise':(2800.,.6,1.75,90.)}
def calm(k):
    n,s,a=k; rpm,load,ped,spd=ST[s]; p=a*B.PSI
    c=W.Car(n,dict(rpm=rpm,speed=spd,pedal=ped,map=250. if s=='idle' else 484.,maf=volts(n,load*rpm/60)),force={**B.HEALTHY_NET,0x6354:90.,0x6898:p,0x689C:p}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(20000)
    return k,dict(timing=round(c.f(0x7E90),2),plate=round(c.f(0x8CE0),2),afr=round(14.7/c.f(0x7310),2),pulse=round(c.f(0x7D94)),idle=round(c.f(0x895C)),torque=round(c.f(0x8558)))
def go(j): return j[0](j[1])
if __name__=='__main__':
    J=[(B.run,(n,3,3000,6000,5400,a,h,.55,.35,1)) for n in T for a in AIR for h in (0,-3)]+[(calm,(n,s,a)) for n in T for s in ST for a in AIR]
    with Pool(9) as p: R=p.map(go,J,1)
    L=[r for r in R if len(r)==3]; C=dict(r for r in R if len(r)==2)
    mid=lambda l: next(x[3] for x in l if x[1]>=4000)                                   # target boost when 4000 rpm is passed
    V={(k[0],k[5],k[6]):(mid(l),r['target'],r) for k,r,l in L}
    print('full pedal, 3rd gear, 3000 to 6000 rpm: outside pressure psi, height m | target boost psi at 4000 rpm (absolute; times outside) | target boost at 6000 rpm (absolute) | duty at the end | code | most over the target: normal turbo, 3 psi weaker')
    for n in T:
        for a in AIR:
            m,e,r=V[n,a,0]; print(f"  {n:7}{a:5.1f}{HIGH[a]:6} | {m:5.1f} ({m+a:.1f}; {(m+a)/a:.2f}) | {e:5.1f} ({e+a:.1f}) | {r['duty']:5.1f} | {r['codes'][0][1] if r['codes'] else '-':6}| {r['over']} {V[n,a,-3][2]['over']}")
    for (n,s,a),r in C.items():
        if a in(14.7,13.0,10.9): print('  ',n,s,a,r)
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('H0',not any(r['bad'] for _,r,_ in L),'every function ran')
    say('H1',all(max(V[n,a,0][0]+a for a in AIR[:4])-min(V[n,a,0][0]+a for a in AIR[:4])<.15 for n in T),'the target is an absolute pressure: at 4000 rpm the same from 14.7 to 13.0 psi outside, so boost rises by what the air loses')
    say('H2',all(V[n,13.0,0][1]<V[n,14.7,0][1]-2 for n in T) and all(abs(V[n,14.0,0][1]+14.0-V[n,14.7,0][1]-14.7)<.1 for n in T[:2]),'at 6000 rpm the tune cuts the target from 13.9 psi down')
    say('H3',[k for k,v in V.items() if v[2]['codes']]==[('20.19c',14.7,0),('20.19c',14.0,0)],'P0108 only in 20.19c at 14.0 psi or more with the normal turbo')
    say('H4',all(C[n,s,a][q]==C[n,s,14.7][q] for n in T for s in ST for a in AIR for q in('timing','afr','pulse','idle','torque')) and all(0<C[n,s,10.9]['plate']-C[n,s,14.7]['plate']<1.5 for n in T for s in ST),'idle and cruise: only the throttle opens a little more')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
