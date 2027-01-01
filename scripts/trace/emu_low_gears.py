#!/usr/bin/env python3
"""Row 312: full pedal in 1st to 4th gear in the whole program: request, boost target, duty, timing, mixture, with boost on target and 5 psi short.  About 1 minute.  Logs: full_pedal_by_gear_in_logs.py."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI
ATM=14.4; SPEED={1:8.5,2:15.,3:19.6,4:26.5}; RPM=(3000.,3500.,4000.,4500.,5000.,5500.,6000.,6300.)
def go(k):
    n,g=k; o={}
    def st(ped,r,p): return dict(rpm=r,pedal=ped,map=(p+ATM)*PSI,maf=volts(n,min(430.,.095*(p+ATM)*r/60)),speed=SPEED[g]*r/1000)
    c=W.Car(n,st(1.15,2500.,-5.),gear=g,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(48000); p=5.
    for r in RPM:
        q=[]
        for short in(5.,0.):
            for _ in range(12): c.state(st(4.4,r,max(0.,c.f(0x5CA4)/PSI-short))); c.drive(150)
            q.append((round(c.f(0x5C98)),))
            if not short: q.append((round(c.f(0x8558)),round(c.f(0x5CA4)/PSI,1),round(c.f(0x5CC4)),round(c.f(0x7E90),1),round(14.7/c.f(0x7310),1),round(c.f(0x63F8),2),round(c.f(0x8CE0))))
        o[r]=q[2]+(q[1][0],q[0][0])
    return k,o,dict(c.e.bad)
NAMES=('request','target psi','duty limit','timing','AFR','load','plate','duty on target','duty 5 psi short')
if __name__=='__main__':
    K=[(n,g) for n in('20.19e','20.19c','stock') for g in(1,2,3,4)]
    with Pool(8) as p: Z=p.map(go,K,1)
    G={k:o for k,o,_ in Z}; ok=[]; print('rom, gear, rpm |',', '.join(NAMES))
    for k,o in G.items():
        for r in RPM: print('  ',*k,'%d'%r,'|',*o[r])
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    dif={n:{g:sorted({NAMES[i] for r in RPM for i,(a,b) in enumerate(zip(G[n,g][r],G[n,3][r])) if abs(a-b)>(1 if i in(7,8) else .11)}) for g in(1,2,4)} for n in('20.19e','20.19c','stock')}
    print('what differs from 3rd gear:',dif)
    say('G0',not any(b for *_,b in Z),'every function ran')
    say('G1',not dif['20.19e'][2] and not dif['20.19c'][2],'2nd gear is the same as 3rd in every number, 20.19e and 20.19c')
    say('G2',not dif['20.19e'][1] and not dif['20.19c'][1],'1st gear too')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
