#!/usr/bin/env python3
"""Row 426: the full pedal pull with the files that are or will be on the car: 20.19e, the real 20.19f and both files named 20.19g (files_19g.py).
3rd and 4th gear from 2000 rpm, turbo model of emu_boost_loop_whole_program.py.  The engine gets the same true air in every file: true airflow is read back into sensor volts with ONE curve (20.19f's, the latest fit to this car),
so a file with another curve sees another airflow, as on the car.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_hot_air_full_pedal as P,files_19g
W,B,PSI,ATM,at=P.W,P.B,P.PSI,P.ATM,P.at; N=('20.19e','20.19f','20.19g first','20.19g')
files_19g.put(W.M.ROMS,B.W.M.ROMS)
GEAR={3:(5.5,20.,4.4),4:(3.3,27.,4.4)}; RP=(2500,2800,3200,3600,4000,4200,4400,4600,4800,5000,5200,5600,6000,6350)
def pull(k):
    n,g,air=k; up,kmh,ped=GEAR[g]; s=dict(p=0.,rpm=2000.); d=[75.]; L=[]
    st=lambda q:dict(rpm=s['rpm'],pedal=q,map=(s['p']+ATM)*PSI,maf=B.volts('20.19f',min(430.,.095*(s['p']+ATM)*s['rpm']/60*P.K(80)/P.K(air))),speed=kmh*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=g,force={**B.HEALTHY_NET,0x6354:90.,0x6364:(air-32)/1.8,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(32000); t0=c.t
    def f(_,t):
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6400.,s['rpm']+up); goal=at(B.HOLD,s['rpm'])+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(ped)); L.append((s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x7E90),c.f(0x63F8),14.7/c.f(0x7310),max(c.f(0x7D94+4*i) for i in range(4))*s['rpm']/1.2e6,c.f(0x8CE0),c.f(0x8558),c.b(0x3234) and c.f(0x3234)))
    c.drive({3:8200,4:13600}[g],f); return k,L,sorted({q for _,q in c.said(t0)}),dict(c.e.bad)
Q=(('boost psi',1,'%5.1f'),('target psi',2,'%5.1f'),('duty %',3,'%5.1f'),('timing',4,'%5.1f'),('load',5,'%5.2f'),('mixture asked',6,'%5.2f'),('injectors open % without dead time',7,'%5.1f'),('plate asked',8,'%5.1f'))
if __name__=='__main__':
    with Pool(8) as p: R={z[0]:z[1:] for z in p.map(pull,[(n,g,80) for g in(4,3) for n in N],1)}
    v=lambda n,g,r,i:next(x for x in R[n,g,80][0] if x[0]>=r-1)[i]
    for g in GEAR:
        print('gear',g,'| rpm',*RP)
        for w,i,f in Q: print('  ',w); [print('      %-14s'%n,' '.join(f%v(n,g,r,i) for r in RP)) for n in N]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    A=[(g,r) for g in GEAR for r in RP]; D=lambda a,b,i:max(abs(v(a,g,r,i)-v(b,g,r,i)) for g,r in A)
    say('P0',not any(r[2] for r in R.values()),'every function ran'); print('   codes during the pulls:',{k[:2]:r[1] for k,r in R.items()})
    say('P1',D('20.19e','20.19f',1)<.6 and D('20.19f','20.19g',1)<.6,'boost within 0.6 psi from e to f to g')
    hi=[v('20.19g',g,r,4)-v('20.19f',g,r,4) for g,r in A]; print('   timing, g less f: %+.2f to %+.2f; second g less first: %.2f at most'%(min(hi),max(hi),D(N[2],N[3],4)))
    print('   largest difference between the two g files:',{w:round(D(N[2],N[3],i),3) for w,i,_ in Q})
    say('P2',max(hi)<1.5,'timing in the pull goes up by less than 1.5 degrees from f to g'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
