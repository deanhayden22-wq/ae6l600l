#!/usr/bin/env python3
"""Row 377: full pedal in 3rd gear from 2500 rpm in 20.19e, begun 3 to 50 s after a start with the coolant at 90 C and at 60 C (turbo model of item 478).  Mixture asked for, injector time, boost, timing, and how much of it is the after-start fuel [7A14] + [7A18]."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_boost_loop_whole_program as B
W,PSI,at=B.W,B.PSI,B.at; ATM=14.4; GO=(3,10,20,30,40,50); AT=(3200,4000,4800,5600,6000); COOL=(90.,60.)
def crank(c,cool):
    """1.2 s at 200 rpm with the cranking flag [726C] = 1: only then the after-start fuel [7354], [7374] is loaded (emu_real_start.py)"""
    def put(a,n,v): c.e.c.flen[a]=n; c.e.c.fval[a]=v; c.e.put(a,n,v)
    put(0x726C,1,1); c.rpm=200.; c.e.set({0x6624:200.,0x679C:200.}); c.drive(1200); put(0x726C,1,0); c.rpm=900.; c.e.set({0x6624:900.,0x679C:900.})
def pull(k):
    n,cool,t=k; s=dict(p=0.,rpm=2500.); L=[]; d=[75.]
    st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=B.volts(n,min(430.,.095*(s['p']+ATM)*s['rpm']/60)),speed=20.*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'rpm':900.,'map':260.,'maf':B.volts(n,4.),'speed':0.},gear=3,force={**B.HEALTHY_NET,0x6354:cool,0x6350:cool,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; crank(c,cool); c.drive(int(t*1000))
    a0=c.f(0x7A14),c.f(0x7A18),c.f(0x7354),c.f(0x7374)
    def f(c,x):
        if x%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']+=5.5; goal=at(B.HOLD,s['rpm'])+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4))
        L.append((s['rpm'],s['p'],14.7/max(.1,c.f(0x7310)),max(c.f(0x7D94+4*i) for i in range(4))*s['rpm']/1.2e6,c.f(0x7E90),c.f(0x7A14)+c.f(0x7A18)+c.f(0x7354)+c.f(0x7374),c.f(0x798C)))
    c.drive(6600,f); return k,a0,[next(x for x in L if x[0]>=r) for r in AT],dict(c.e.bad)
if __name__=='__main__':
    K=[(n,c,t) for n,c in(('20.19e',90.),('20.19e',60.),('stock',90.)) for t in GO]
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(pull,K,1)}
    print('rom, coolant at the start C, seconds until the pedal | after-start fuel then | at rpm',*AT,': boost psi, mixture asked, injector % open, timing, after-start part')
    for k in K: print('  ',*k,'| %.2f |'%sum(R[k][0]),' | '.join('%4.1f %.1f %3.0f%% %4.1f %.2f'%(x[1],x[2],x[3],x[4],x[5]) for x in R[k][1]))
    ok=[]; q=lambda k,i,j:R[k][1][i][j]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    h=lambda t:('20.19e',90.,t)
    say('F0',not any(r[2] for r in R.values()),'every function ran')
    say('F1',max(abs(q(h(a),i,1)-q(h(50),i,1)) for a in GO for i in range(5))<.6 and max(abs(q(h(a),i,4)-q(h(50),i,4)) for a in GO for i in range(5))<.6,'boost and timing are the same whenever the pull begins')
    d=[q(h(3),i,3)-q(h(50),i,3) for i in range(5)]; say('F2',max(d)>5,'3 s after a hot start the injectors are %s points more open, mixture %s instead of %s'%(' '.join('%.0f'%x for x in d),' '.join('%.1f'%q(h(3),i,2) for i in range(5)),' '.join('%.1f'%q(h(50),i,2) for i in range(5))))
    say('F3',max(abs(q(h(40),i,2)-q(h(50),i,2)) for i in range(5))<.1,'from 40 s on nothing is left')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
