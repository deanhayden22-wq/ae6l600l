#!/usr/bin/env python3
"""Row 342: the 1000 cc/min worksheet in a copy of 20.19e, warm closed loop at five steady points, with injectors whose dead time or flow is not what the table says.  Which pattern do AFC + AFL show, and does the sum of injector_errors_from_logs.py give the number back?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_injector_swap_whole_program as J, injector_errors_from_logs as L
from emu_fuel_learning_maf import Fuel,bits
J.W.M.ROMS['x']=J.swap('f124'); K=J.K
P={'idle':(850,.25),'light 1600':(1600,.17),'10 g/s':(2000,.3),'28 g/s':(2800,.6),'39 g/s':(3600,.65)}
CASE={'as the table says':(0,0),'dead time 0.10 ms too long in the table':(100,0),'dead time 0.10 ms too short':(-100,0),'flow 5 % more than set':(0,5),'both: 0.10 ms too long, flow 5 % more':(100,5)}
class C(Fuel):
    dead=0; flow=0
    def exhaust(s):
        pw=s.f(0x7D94); g=s.true*s.rpm/60; s.pipe.append(s.true*4916*s.f(0x7BC4)*s.flex/((pw+s.dead)*(1+s.flow/100)) if pw>200 else 1.3)
        while len(s.pipe)>s.slow*(60+1500/g): s.out=s.pipe.popleft(); s.lam+=(s.out-s.lam)/60
        s.hold(0x653C,4,bits(max(.7,min(2.,s.lam))))
def one(k):
    c,p=k; x=C('x',*P[p],flex=K); x.dead,x.flow=CASE[c]; x.run(14000); x.run(22000); v=[]; x.run(4000,lambda cc,t:v.append((sum(cc.trims()),cc.f(0x7D94)))); return k,sum(a for a,_ in v)/len(v),sum(b for _,b in v)/len(v)/1000,x.b(0x7448),dict(x.e.bad)
if __name__=='__main__':
    with Pool(12) as p: R={k:x for k,*x in p.map(one,[(c,q) for q in P for c in CASE],1)}
    print('AFC + AFL %, and injector time without dead time in ms |',' | '.join(P)); ok=[]; F={}
    for c in CASE:
        b={i:(R[c,q][1]/K/(1+R[c,q][0]/100),-R[c,q][0],50) for i,q in enumerate(P)}; z={i:(R['as the table says',q][1]/K/(1+R['as the table says',q][0]/100),-R['as the table says',q][0],50) for i,q in enumerate(P)}; F[c]=L.solve(b,z,K)
        print('  %-40s |'%c,' | '.join('%+6.1f (%.2f)'%(R[c,q][0],R[c,q][1]) for q in P),'| found: flow %+.1f %%, dead time %+.3f ms'%F[c][:2])
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('D0',all(x[2] for x in R.values()) and not any(x[3] for x in R.values()),'closed loop in every run, every function ran')
    d=R['dead time 0.10 ms too long in the table','idle'][0]-R['as the table says','idle'][0]; e=R['dead time 0.10 ms too long in the table','39 g/s'][0]-R['as the table says','39 g/s'][0]; say('D1',abs(d)>2.3*abs(e),'dead time: %.1f %% at idle but %.1f %% at 39 g/s'%(d,e))
    q=[R['flow 5 % more than set',p][0]-R['as the table says',p][0] for p in P]; u=[R['dead time 0.10 ms too long in the table',p][0]-R['as the table says',p][0] for p in P]; say('D2',max(q)-min(q)<2 and max(u)-min(u)>8,'flow: %.1f to %.1f %% everywhere; dead time: %.1f to %.1f %%'%(max(q),min(q),max(u),min(u)))
    say('D3',all(abs(F[c][0]-CASE[c][1])<1.5 and abs(F[c][1]*1000-CASE[c][0])<15 for c in CASE),'the sum gives the made-up errors back within %.1f %% and %.0f us'%(max(abs(F[c][0]-CASE[c][1]) for c in CASE),max(abs(F[c][1]*1000-CASE[c][0]) for c in CASE)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
