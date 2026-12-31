#!/usr/bin/env python3
"""Row 303: a full-pedal upshift in the whole program with the turbo model of item 478.  3rd to 4th gear, pedal up 0.4 s.  About 2 minutes."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import at,HOLD,HEALTHY_NET,PSI,LIMIT
SPEED={3:20.,4:26.5}; ATM=14.4          # km/h per 1000 rpm; the rise after the shift, 25 psi/s, is from the logs
def run(k):
    n,first,off,hold,s2=k; rise=25.; s={'p':0.,'rpm':3200.}; g=[3]
    def st(ped): return dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=volts(n,max(4.,min(430.,.095*(s['p']+ATM)*s['rpm']/60))),speed=SPEED[g[0]]*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=3,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(15000); t0=c.t; duty=[75.]; L=[]; S=[None]
    def f(_,t):
        if t%10: return
        duty.append(c.f(0x5C98)); duty[:]=duty[-8:]; ped=4.4
        if S[0] is None:
            s['rpm']+=5.5; r=at([(3000,8.),(3600,12.),(4200,20.),(7000,26.)],s['rpm'])
            if s['rpm']>=first: S[0]=t
        if S[0] is not None:
            e=t-S[0]
            if e<off: ped=1.15; s['rpm']-=first*(1-SPEED[3]/SPEED[4])/(off/10); s['p']+=(-10-s['p'])*.10; g[0]=3
            else:
                if g[0]!=4: c.e.set({0x6810:s2,0x5FC0:s2}); g[0]=4
                s['rpm']+=2.6; r=60. if e<off+200 else rise
        if S[0] is None or t-S[0]>=off:
            goal=at(HOLD,s['rpm'])+hold+.55*(duty[0]-60); s['p']+=max(-30.,min(r,(goal-s['p'])/.35))/100
        c.state(st(ped)); L.append(((t-S[0]-off)/1000 if S[0] else None,round(s['rpm']),s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x5CB0),c.f(0x7E90),c.b(0x7D80)&15,c.b(0x9707),14.7/max(.1,c.u16(0x6852)*.0004882812),c.f(0x8558),c.f(0x63F8)))
    c.drive(int((first-3200)/.55)+off+2500,f); A=[x for x in L if x[0] is not None and x[0]>=0]
    return k,dict(top=round(max(x[2] for x in A)+ATM,1),above=sum(x[2]+ATM>LIMIT for x in A)/100,over=round(max(x[2]-x[3] for x in A if x[3]>12),1),codes=[(round((t0+t-S[0]-off)/1000,2),q) for t,q in c.said(t0) if q.startswith('P01')],duty0=round(sum(x[4]<1 for x in A)/100,2),I=max(abs(x[5]) for x in A if x[0]<.6),last=A[-1][2]-A[-1][3]),A[::20],dict(c.e.bad)
if __name__=='__main__':
    K=[(n,r,o,h,4) for n in('20.19c','20.19e') for r in(5800.,4800.) for o in(400,800) for h in(0,3)]+[('20.19c',5800.,400,h,3) for h in(0,3)]
    with Pool(8) as p: Z=p.map(run,K,1)
    R={k:r for k,r,_,_ in Z}; print('rom, shift rpm, pedal up ms, turbo stronger psi, gear the program sees after the shift | psi absolute at most after the shift, s over 36.48, most over target, pressure codes (s after the shift), s with duty 0, I in the first 0.6 s, psi over target 2.1 s after')
    for k,r,_,_ in Z: print('  ',*k,'|',r['top'],r['above'],r['over'],r['codes'],r['duty0'],round(r['I'],2),round(r['last'],2))
    for k,_,a,_ in Z:
        if k in(('20.19e',5800.,400,0,4),('20.19c',5800.,400,0,4)):
            print('  ',*k,': s after the pedal is down, rpm, boost, target, duty, I, timing, injectors cut, pressure code flag, commanded AFR, torque request, load')
            for x in a: print('     ',*[round(y,1) if isinstance(y,float) else y for y in x])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    e=[r for k,r in R.items() if k[0]=='20.19e']; c=[r for k,r in R.items() if k[0]=='20.19c' and k[4]==4]; b=[r for k,r in R.items() if k[4]==3]
    say('U0',not any(z[3] for z in Z),'every function ran')
    say('U1',all(r['over']<2.5 and abs(r['last'])<1.5 for r in R.values()),f"boost comes back with {min(r['over'] for r in R.values())} to {max(r['over'] for r in R.values())} psi over the target at most")
    say('U2',all(r['I']<1 for r in R.values()) and all(x[4]>60 for k,_,a,_ in Z for x in a if x[0]<.5),'the integral starts again from 0; duty is back at its start value as soon as the pedal is down')
    say('U3',not any(r['codes'] or r['above'] for r in e),'20.19e: never over 36.48 psi absolute, no code')
    say('U4',all(r['above']<.5 for r in c) and all(r['above']>1 for r in b),f"20.19c: {min(r['above'] for r in c)} to {max(r['above'] for r in c)} s over 36.48 psi absolute after a shift to 4th, {min(r['above'] for r in b)} to {max(r['above'] for r in b)} s if the new gear were 3rd")
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
