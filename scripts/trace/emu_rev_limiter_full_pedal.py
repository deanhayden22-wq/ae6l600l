#!/usr/bin/env python3
"""Row 310: held at full pedal into the 6700 rpm limiter in the whole program, 2nd / 3rd / 4th gear.  About 2 minutes.
Made up: how fast rpm rises and falls (1120 / 730 rpm/s at 17 psi in 2nd / 3rd from the logs, less with less air, road drag 10 / 20 / 35 % of that) and how fast boost falls without fuel (time constant 0.15, 0.4, 1.0 s) and comes back (40 psi/s)."""
import math,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI
ATM=14.4; SPEED={2:14.,3:20.,4:26.5}; UP={2:1120.,3:730.,4:400.}; DRAG={2:.1,3:.2,4:.35}; TAU=(.15,.4,1.)
def run(k):
    n,gear,tau=k; s={'p':17.,'rpm':5600.}; L=[]; cut=[0]
    def st(ped): return dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=volts(n,max(4.,min(430.,.095*(s['p']+ATM)*s['rpm']/60))),speed=SPEED[gear]*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'rpm':3000.,'map':500.,'maf':1.75},gear=gear,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(48000); t0=c.t
    def f(_,t):
        if t%10: return
        m=c.b(0x7D80)&15==15
        if t-t0>1000:                         # first second: rpm held, the loop settles
            s['rpm']=max(1000.,s['rpm']+UP[gear]*((0 if m else (s['p']+ATM)/31.4)-DRAG[gear])/(1-DRAG[gear])/100)
            tg=min(c.f(0x5CA4)/PSI,18.); s['p']+= (-4-s['p'])*(1-math.exp(-.01/tau)) if m else max(-.3,min(.4,tg-s['p']))
        c.state(st(4.4)); L.append(((t-t0)/1000,s['rpm'],s['p'],m,c.f(0x5C98),c.f(0x5CB0),c.f(0x7E90),14.7/max(.1,c.f(0x7310)),c.f(0x8CE0),c.f(0x5CA4)/PSI,c.f(0x7BCC),c.f(0x81F0),c.f(0x3234)))
    c.drive(9000,f); return k,L,[(round(t/1000,2),q) for t,q in c.said(t0)],dict(c.e.bad)
def cuts(L):
    o=[]; a=None
    for x in L:
        if x[3] and a is None: a=x
        if not x[3] and a is not None: o.append((a,x)); a=None
    return o
if __name__=='__main__':
    K=[(n,g,t) for n in('20.19e','20.19c','stock') for g in(2,3,4) for t in TAU]
    with Pool(9) as p: Z=p.map(run,K,1)
    ok=[]; C={k:cuts(L) for k,L,*_ in Z}
    print('rom, gear, boost time constant s | highest rpm in 8 s, s to 6500 and to the cut from 5600 | first cut: rpm, boost, ms without fuel, rpm and boost when it returns | cuts in the run | duty and integral at the cut -> at the return')
    for k,L,said,_ in Z:
        q=C[k]; at=lambda r:next(('%.1f'%(x[0]-1) for x in L if x[1]>=r),'-'); h='  %s %d %.2f | %d, %s, %s | '%(*k,max(x[1] for x in L),at(6500),at(6698))
        if not q: print(h+'no cut'); continue
        a,b=q[0]; print(h+'%d %.1f %d ms %d %.1f | %d | %.0f %.2f -> %.0f %.2f'%(a[1],a[2],1000*(b[0]-a[0]),b[1],b[2],len(q),a[4],a[5],b[4],b[5]))
    L=dict((z[0],z[1]) for z in Z)['20.19e',3,.4]; print('course of 20.19e in 3rd, 0.4 s: s, rpm, boost, no fuel, duty, integral, timing, command, plate, target psi, 15 % after a cut, FBKC')
    for x in L:
        if x[1]>6350 and round(x[0]*100)%25==0 and x[0]<6: print('    ',*[round(v,2) if isinstance(v,float) else v for v in x[:12]])
    print('codes set (all runs):',sorted({c for *_,s,_ in Z for _,c in s}))
    print('two real hits, both in an upshift with the clutch down: 6-5 20.17a log0001 at 29413.92 s, 6744 rpm, one row without fuel; 7-12 20.18 log0005 at 166187.40 s, 6681 rpm, 21.6 to 15.7 psi absolute in 40 ms, one row without fuel')
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    q=[a for c in C.values() for a in c]
    say('L0',not any(b for *_,b in Z),'every function ran')
    say('L1',all(6679<a[1]<6760 for a,_ in q),'no cut under 6680 rpm')
    say('L2',all(b[2]<10.3 for _,b in q),'fuel returns only when manifold pressure is under 1260 mmHg = 24.4 psi absolute (10.0 psi boost at the 14.4 psi used here), up to one task late')
    F={k:c[0] for k,c in C.items() if c}
    say('L3',all(a[2]<15 and b[0]-a[0]<.45 for a,b in F.values()) and all(a[2]<1.3 for k,(a,b) in F.items() if k[0]=='20.19c'),'boost is already going down at the first cut, because the pedal map asks for less near the limit: at most %.1f psi in 20.19e, %.1f in 20.19c'%tuple(max(a[2] for k,(a,_) in F.items() if k[0]==n) for n in('20.19e','20.19c')))
    say('L4',not {c for *_,s,_ in Z for _,c in s},'no fault codes')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
