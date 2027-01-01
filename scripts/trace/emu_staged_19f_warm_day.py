#!/usr/bin/env python3
"""Row 415: does the staged 20.19f (item 580) take off the same at 40, 68, 90, 110 and 130 F intake air?  Ten points: pull-away, highway, and the light-load spot of the August knocks (2000 to 3000 rpm, load 1.0 to 1.2, item 557).  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F
W=F.W; N=('20.19e','20.19f staged','20.19c'); AIR=(40,68,90,110,130); SP=((1700,1.1),(2000,1.1),(2000,1.25),(2300,1.1),(2300,1.25),(2600,1.1),(2900,1.1),(3200,1.),(3350,1.),(3350,1.15))
def pt(k):
    n,a,(r,l)=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=F.volts('20.19e',l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:(a-32)/1.8,0x971C:0,0x9704:0}); c.drive(9000); return k,c.f(0x7E90),c.f(0x9244),dict(c.e.bad)
if __name__=='__main__':
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(pt,[(n,a,s) for n in N for a in AIR for s in SP],3)}
    print('rpm, load | timing of 20.19e at',*['%d F'%a for a in AIR],'| 20.19f less that | cam, 20.19e, 20.19f, 20.19c at 68 F')
    for s in SP: print('   %d %.2f |'%s,' '.join('%5.1f'%R['20.19e',a,s][0] for a in AIR),'|',' '.join('%+.2f'%(R['20.19f staged',a,s][0]-R['20.19e',a,s][0]) for a in AIR),'|',*['%.1f'%R[n,68,s][1] for n in N])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    d=lambda a,s,i:R['20.19f staged',a,s][i]-R['20.19e',a,s][i]; say('Q0',not any(v[-1] for v in R.values()),'every function ran'); say('Q1',all(abs(d(a,s,i)-d(68,s,i))<.03 for a in AIR for s in SP for i in(0,1)),'20.19f takes off the same timing and cam in any air')
    say('Q2',all(abs(R['20.19e',a,s][1]-R['20.19e',68,s][1])<.05 for a in AIR for s in SP),'the cam does not follow intake air'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
