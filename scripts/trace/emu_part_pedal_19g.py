#!/usr/bin/env python3
"""Row 434: part pedal in the rebuilt 20.19g against the first 20.19g and 20.19f.  Whole program, steady pedal, 1800 to 3600 rpm: torque request, plate asked for, boost target, duty.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,files_19g
W=F.W; files_19g.put(W.M.ROMS); N=('20.19f','20.19g first','20.19g'); R_=(1800,2100,2400,2600,2800,3000,3200,3400,3600); V=(1.4,1.6,1.8,2.0,2.2,2.4,2.6,2.8,3.0,3.3,3.6,4.0,4.4)
def row(k):
    n,r=k; st=lambda v:dict(rpm=float(r),speed=r/42.,pedal=v,map=760.,maf=F.volts('20.19f',r/60*1.0)); c=W.Car(n,st(V[0]),force={0x6354:90.,0x6350:88.,0x6364:20.,0x971C:0,0x9704:0}); c.drive(3000); o=[]
    for v in V: c.state(st(v)); c.drive(1500); o.append((c.f(0x64D8),c.f(0x8558),c.f(0x8CE0),c.f(0x5CA4)/51.715,c.f(0x5C98)))
    return k,o,dict(c.e.bad)
if __name__=='__main__':
    with Pool(9) as p: R={z[0]:z[1:] for z in p.map(row,[(n,r) for n in N for r in R_],1)}
    print('pedal % |',*['%6.0f'%R[N[0],R_[0]][0][i][0] for i in range(len(V))])
    for w,i in(('plate asked for, % as the program counts',2),('boost target, psi absolute',3),('duty %',4)):
        print(w,'| 20.19f, then how far the rebuilt 20.19g is above it')
        for r in R_: print('  %d |'%r,*['%6.1f'%x[i] for x in R[N[0],r][0]]); print('       |',*['%+6.1f'%(y[i]-x[i]) for x,y in zip(R[N[0],r][0],R[N[2],r][0])])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    d=lambda a,b,i:max(abs(x[i]-y[i]) for r in R_ for x,y in zip(R[a,r][0],R[b,r][0])); say('T0',not any(x[1] for x in R.values()),'every function ran'); say('T1',d(N[0],N[1],2)<.05,'the first 20.19g asks for the same plate as 20.19f'); say('T2',d(N[0],N[2],1)<.05 and d(N[0],N[2],3)<.05,'torque request and boost target are the same in all three'); print('   largest plate difference %.1f, duty %.1f'%(d(N[0],N[2],2),d(N[0],N[2],4)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
