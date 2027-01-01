#!/usr/bin/env python3
"""Row 297: the gear bytes [6810] and [5FC0] in the whole program with the speeds this gearbox gives (rpm per km/h from the logs): right gear, how fast after a shift, clutch down, what moves with it."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
REAL={1:116.3,2:63.2,3:51.6,4:38.4,5:24.6}
def car(n,g,rpm=3000.,ped=1.8,load=.8):
    c=W.Car(n,dict(rpm=rpm,pedal=ped,speed=rpm/REAL[g],map=100+load*640,maf=volts(n,load*rpm/60)),force={0x6354:90.,0x971C:0,0x9704:0}); c.e.free(0x6810,0x5FC0); [c.e.put(a,1,0) for a in(0x971C,0x9704)]; return c
def go(c,n,g,rpm=3000.,ped=1.8,load=.8,times=1.): c.state(dict(rpm=rpm,pedal=ped,speed=rpm/REAL[g]*times,map=100+load*640,maf=volts(n,load*rpm/60)))
def gears(n):
    c=car(n,1); c.drive(3000); o={}
    for g in REAL:
        go(c,n,g); t0=c.t; t=[None,None]
        def e(cc,x):
            for i,a in enumerate((0x6810,0x5FC0)):
                if t[i] is None and c.b(a)!=old[i]: t[i]=x-t0
        old=(c.b(0x6810),c.b(0x5FC0)); c.drive(500,e); o[g]=(c.b(0x6810),c.b(0x5FC0),t if g>1 else None)
    slip={}
    for k in(1.,.97,.94,.92): go(c,n,3,times=k); c.drive(300); slip[k]=c.b(0x6810)
    go(c,n,3); c.e.set({0x65C0:1}); c.drive(500); neutral=c.b(0x6810),c.b(0x5FC0); return n,o,slip,neutral
def full(k):
    n,g=k; c=car(n,g,4500.,4.4,2.); c.drive(6000); r=dict(gear=c.b(0x6810),torque=round(c.f(0x8558)),target=round(c.f(0x5CA8)/51.71493,1),duty=round(c.f(0x5C98),1),timing=round(c.f(0x7E90),1),fuel=round(c.f(0x7D94)),throttle=round(c.f(0x8CE0),1)); return k,r
def job(j): return j[0](j[1])
if __name__=='__main__':
    T=('20.19e','20.19c','stock')
    with Pool(6) as p: R=p.map(job,[(gears,n) for n in T]+[(full,(n,g)) for n in T for g in(1,2,3,4,5)],1)
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    A={r[0]:r[1:] for r in R[:3]}; F=dict(R[3:])
    for n in T: print('  ',n,'gear engaged: (gear byte, second gear byte, ms to follow each)',A[n][0],'| 3rd with the wheels turning slower by the factor',A[n][1],'| neutral or clutch switch',A[n][2])
    for k,r in F.items(): print('  ','full pedal, 4500 rpm',*k,r)
    say('B1',all(A[n][0][g][:2]==(g,g) for n in T[:2] for g in REAL),'the tune finds the right gear in all five gears of this gearbox')
    say('B2',[A['stock'][0][g][0] for g in REAL]==[1,2,2,3,5],'the stock thresholds would read 3rd as 2nd and 4th as 3rd')
    say('B3',all(x is not None and x<=40 for n in T[:2] for g in REAL if g>1 for x in A[n][0][g][2]),'both bytes follow a shift within 40 ms')
    say('B4',all(A[n][1][.94]==3 and A[n][1][.92]==2 for n in T[:2]),'3rd is read as 2nd when speed per rpm falls 7 % or more')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
