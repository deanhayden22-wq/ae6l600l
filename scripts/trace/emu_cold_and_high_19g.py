#!/usr/bin/env python3
"""Row 436: full pedal with 20.19e and the rebuilt 20.19g in cold air and on high ground: 3rd gear from 2500 rpm, turbo model of emu_boost_loop_whole_program.py, true air as in emu_full_pedal_19f_19g.py.  On high ground the turbo model keeps its gauge boost, which is a guess.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_hot_air_full_pedal as P,files_19g
W,B,PSI,at=P.W,P.B,P.PSI,P.at; files_19g.put(W.M.ROMS,B.W.M.ROMS); N=('20.19e','20.19g'); C=((80,14.4),(50,14.4),(30,14.4),(10,14.4),(80,12.8),(30,12.8)); RP=(3200,3600,4000,4400,4800,5200,5600,6000,6350)
def pull(k):
    n,air,atm=k; s=dict(p=0.,rpm=2500.); d=[75.]; L=[]
    st=lambda q:dict(rpm=s['rpm'],pedal=q,map=(s['p']+atm)*PSI,maf=B.volts('20.19f',min(430.,.095*(s['p']+atm)*s['rpm']/60*P.K(80)/P.K(air))),speed=20*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6364:(air-32)/1.8,0x6898:atm*PSI,0x689C:atm*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(32000); t0=c.t
    def f(_,t):
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6400.,s['rpm']+5.5); goal=at(B.HOLD,s['rpm'])+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4)); L.append((s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x7E90),c.f(0x63F8),max(c.f(0x7D94+4*i) for i in range(4))*s['rpm']/1.2e6))
    c.drive(7300,f); return k,L,sorted({q for _,q in c.said(t0)}),dict(c.e.bad)
if __name__=='__main__':
    with Pool(9) as p: R={z[0]:z[1:] for z in p.map(pull,[(n,a,b) for n in N for a,b in C],1)}
    v=lambda k,r,i:next(x for x in R[k][0] if x[0]>=r-1)[i]
    print('air F, outside psi | rpm',*RP)
    for w,i,f in(('boost psi',1,'%5.1f'),('target psi as the program holds it',2,'%5.1f'),('duty %',3,'%5.1f'),('timing',4,'%5.1f'),('load',5,'%5.2f'),('injectors open % without dead time',6,'%5.1f')):
        print(w); [print('   %-7s %3d F %.1f |'%((n,)+c),' '.join(f%v((n,)+c,r,i) for r in RP)) for c in C for n in N]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    D=lambda i:max((abs(v(('20.19g',)+c,r,i)-v(('20.19e',)+c,r,i)),c,r) for c in C for r in RP if r>=4000); say('V0',not any(r[2] for r in R.values()),'every function ran'); print('   codes:',{k:r[1] for k,r in R.items() if r[1]})
    say('V1',D(1)[0]<.6 and D(6)[0]<3,'from 4000 rpm up the two files give the same pull: boost within %.2f psi, injectors %.1f %%, timing %.2f'%(D(1)[0],D(6)[0],D(4)[0])); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
