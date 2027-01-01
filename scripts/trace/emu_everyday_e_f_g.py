#!/usr/bin/env python3
"""Row 427: the same real air in 20.19e, the real 20.19f and 20.19g, steady and warm.  True airflow becomes sensor volts by one curve (20.19f's), so a file with another curve reads another airflow, as on the car.
What each file makes of it: load, timing, cam.  The mixture is left out: the model car carries P0032 and so never runs closed loop (item 558).  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,files_19g
W=F.W; files_19g.put(W.M.ROMS); N=('20.19e','20.19f','20.19g'); R_=(1600,2000,2400,2800,3200,3600,4000,4400,4800); L_=(.5,.7,.85,.95,1.05,1.15,1.3,1.5,1.7,1.9)
SEE=lambda n:'20.19f'
OUTS=lambda c:(c.f(0x63F8),c.f(0x7E90),c.f(0x9244),14.7/c.f(0x7310))
def row(k):
    """one warm-up per engine speed, then 2 s at each load (against 7 s from the start at every point: the same, see the trace)"""
    n,r=k; st=lambda l:dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=F.volts(SEE(n),l*r/60)); c=W.Car(n,st(L_[0]),force={0x6354:0.,0x6350:88.,0x6364:20.,0x971C:0,0x9704:0}); c.drive(3000); o=[]
    for l in L_: c.state(st(l)); c.drive(2000); o.append(((n,(r,l)),OUTS(c),dict(c.e.bad)))
    return o
if __name__=='__main__':
    SP=[(r,l) for r in R_ for l in L_]
    with Pool(9) as p: R={z[0]:z[1:] for q in p.map(row,[(n,r) for n in N for r in R_],1) for z in q}
    v=lambda n,s,i:R[n,s][0][i]
    for w,i,f in(('load %, against 20.19f',0,'%+5.1f'),('timing, degrees against 20.19f',1,'%+5.2f'),('cam, degrees against 20.19f',2,'%+5.1f')):
        for n in('20.19e','20.19g'):
            print(w,'|',n,'| true load',*['%5.2f'%l for l in L_]); [print('   %d |'%r,' '.join(f%(100*(v(n,(r,l),0)/v(N[1],(r,l),0)-1) if i==0 else v(n,(r,l),i)-v(N[1],(r,l),i)) for l in L_)) for r in R_]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('D0',not any(r[-1] for r in R.values()),'every function ran'); m=lambda n,i:max((abs(v(n,s,i)-v(N[1],s,i)),s) for s in SP); print('   largest: timing e %s, g %s; cam e %s, g %s'%tuple(('%.2f at %s'%m(n,i)) for i in(1,2) for n in('20.19e','20.19g')))
    say('D1',all(abs(v(n,s,0)/v(N[1],s,0)-1)<.045 for n in N for s in SP),'load within 4.5 % between the files'); say('D2',m('20.19e',1)[0]<1.5,'timing e against f within 1.5 degrees'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
