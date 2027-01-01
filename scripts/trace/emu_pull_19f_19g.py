#!/usr/bin/env python3
"""Row 425: docs/next-steps-with-the-car.md said that a full pedal pull with the real 20.19f had not been emulated.  Here it is, 3rd gear from 2500 rpm with the turbo model of item 545: 20.19e, 20.19f, 20.19g (pull request 72) and the rebuilt 20.19g (pull request 75) if its branch is there.
The same sensor voltage goes into all files, so a changed airflow curve shows as it would on the car.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_cam_step_in_19g as S,emu_pull_that_tests_19e as P
W,B,PSI,at,ATM=P.W,P.B,P.PSI,P.at,P.ATM; N=['20.19e']+S.N
def pull(k):
    n,first,hold=k; v,acc=P.GEAR[3]; s=dict(p=0.,rpm=float(first)); d=[75.]
    st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=B.volts('20.19e',min(430.,.095*(s['p']+ATM)*s['rpm']/60)),speed=v*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(40000); t0=c.t; L=[]
    def f(_,t):
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6650.,s['rpm']+acc/100); goal=at(B.HOLD,s['rpm'])+hold+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4))
        L.append((s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x7E90),14.7/c.f(0x7310),max(c.f(0x7D94+4*i) for i in range(4))*s['rpm']/1.2e6,c.f(0x63F8),c.f(0x9244)))
    c.drive(int((6650-first)/acc*1000)+200,f); return k,L,sorted({q for t,q in c.said(t0)}),dict(c.e.bad)
if __name__=='__main__':
    with Pool(8) as p: R={z[0]:z[1:] for z in p.map(pull,[(n,2500,h) for n in N for h in(0,3)],1)}
    g=lambda L,r:next(x for x in L if x[0]>=r); print('3rd gear, full pedal; '+' / '.join(N)); print('rpm | boost psi | target | duty % | timing | mixture asked, AFR | injectors open % | load | cam target')
    for r in range(2800,6601,400): q=[g(R[n,2500,0][0],r) for n in N]; print('   %d |'%r,' | '.join('/'.join(f%x[i] for x in q) for i,f in((1,'%.1f'),(2,'%.1f'),(3,'%.0f'),(4,'%.1f'),(5,'%.2f'),(6,'%.0f'),(7,'%.2f'),(8,'%.0f'))))
    print('with a turbo that makes 3 psi more: highest boost',[round(max(x[1] for x in R[n,2500,3][0]),1) for n in N],'| codes',[R[n,2500,h][1] for n in N for h in(0,3)]); ok=[]
    def d(a,b,i,lo=2800,hi=6600): return max((abs(x[i]-y[i]),round(x[0])) for x,y in zip(R[a,2500,0][0],R[b,2500,0][0]) if lo<=x[0]<=hi)
    for a,b in zip(N,N[1:]): print('largest difference %s to %s (at rpm):'%(a,b),{q:(round(d(a,b,i)[0],2),d(a,b,i)[1]) for q,i in(('boost',1),('target',2),('duty',3),('timing',4),('AFR',5),('injectors',6),('load',7),('cam',8))})
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('Q0',not any(v[-1] for v in R.values()),'every function ran'); say('Q1',all(R[n,2500,h][1]==R['20.19e',2500,h][1] for n in N for h in(0,3)),'no code more or less than 20.19e')
    say('Q2',all(d('20.19e',n,1)[0]<.5 and d('20.19e',n,2)[0]<.5 for n in N[1:]),'boost and its target within 0.5 psi of 20.19e')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
