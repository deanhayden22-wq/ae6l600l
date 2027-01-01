#!/usr/bin/env python3
"""Row 401: does the staged 20.19f (item 580) change the full pedal pull?  3rd and 4th gear from 2000 rpm, turbo model of emu_boost_loop_whole_program.py, at 40 and 80 F air, against 20.19e.  And part pedal in 5th (the roll-on of 12-9).  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_hot_air_full_pedal as P,emu_staged_19f as F
W,B,PSI,ATM,at=P.W,P.B,P.PSI,P.ATM,P.at; N=('20.19e','20.19f staged'); [m.ROMS.__setitem__(N[1],F.F) for m in(W.M,B.W.M)]
GEAR={3:(5.5,20.,4.4),4:(3.3,27.,4.4),5:(1.1,40.3,2.6)}                                     # rpm per 10 ms, km/h per 1000 rpm, pedal V
def pull(k):
    n,g,air=k; up,kmh,ped=GEAR[g]; s=dict(p=0.,rpm=2000.); d=[75.]; L=[]
    st=lambda q:dict(rpm=s['rpm'],pedal=q,map=(s['p']+ATM)*PSI,maf=B.volts('20.19e',min(430.,.095*(s['p']+ATM)*s['rpm']/60*P.K(80)/P.K(air))),speed=kmh*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=g,force={**B.HEALTHY_NET,0x6354:90.,0x6364:(air-32)/1.8,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(40000); t0=c.t
    def f(_,t):
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6400.,s['rpm']+up); goal=at(B.HOLD,s['rpm'])*(1. if g<5 else .45)+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm'])*(1. if g<5 else .4),(goal-s['p'])/.35))/100; c.state(st(ped)); L.append((s['rpm'],c.t,s['p'],c.f(0x5C98),c.f(0x7E90),c.f(0x63F8),14.7/c.f(0x7310),c.f(0x9244),c.f(0x8558)))
    c.drive({3:8200,4:13600,5:16000}[g],f); return k,L,sorted({q for _,q in c.said(t0)}),dict(c.e.bad)
RP=(2100,2300,2500,2800,3100,3400,3700,4000,4500,5200,6000)
if __name__=='__main__':
    K=[(n,g,a) for g in GEAR for a in(40,80) for n in N]
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(pull,K,1)}
    w={}; w2={}
    for g in GEAR:
        for a in(40,80):
            x,y=R[N[0],g,a][0],R[N[1],g,a][0]; q=[(u,v) for u,v in zip(x,y)]; w[g,a]=[max(abs(u[i]-v[i]) for u,v in q) for i in range(2,9)]; w2[g,a]=max(u[4]-v[4] for u,v in q),max(v[4]-u[4] for u,v in q)
            pick=lambda L,r:next((z for z in L if z[0]>=r),None); print('gear %d, %d F | rpm: load, boost psi, timing 19e -> 19f, cam 19e -> 19f |'%(g,a),' '.join('%d: %.2f %.0f %.1f->%.1f %.0f->%.0f;'%(r,u[5],u[2],u[4],v[4],u[7],v[7]) for r in RP for u,v in((pick(x,r),pick(y,r)),) if u))
    print('largest difference in the whole pull: boost, duty, timing, load, mixture, cam, torque request'); [print('   gear %d, %d F |'%k,' '.join('%.2f'%x for x in v),'| timing lower by %.2f, higher by %.2f'%w2[k]) for k,v in w.items()]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('V0',not any(r[-1] for r in R.values()) and len({tuple(r[1]) for r in R.values()})==1,'every function ran, no code more or less'); say('V1',all(v[0]<.05 and v[1]<.1 and v[4]<.02 and v[6]<.1 for v in w.values()),'boost, duty, mixture and torque request are the same in every pull')
    hi=max(abs(u[4]-v[4]) for g in(3,4) for a in(40,80) for u,v in zip(R[N[0],g,a][0],R[N[1],g,a][0]) if u[5]>1.75); say('V2',hi<.02,'full pedal above load 1.75: timing the same (%.2f)'%hi); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
