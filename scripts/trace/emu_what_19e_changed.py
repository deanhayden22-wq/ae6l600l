#!/usr/bin/env python3
"""Row 352: the changes of 20.19e as the whole program delivers them, beside 20.19c: cam target [9244], is it in open loop ([798C] above 0), boost target [5CA4] and duty [5C98] at full torque request, torque request [8558] at full pedal and 6400 rpm.
The logs' side is in tested_cells_in_logs.py and cam_cells_before_after.py."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as E
CAM=((2800,1.05),(3200,1.05),(3200,1.25),(3200,1.6)); OL=tuple((3400,l) for l in(.65,.7,.75,.8,.85,.9,.95)); FULL=((3200,1.9),(4400,2.6))
def one(k):
    n,r,l=k; c=E.Knock(n,r,l); c.drive(4000); return k,c.f(0x9244),c.f(0x798C),(c.f(0x5CA4)-0)/51.715,c.f(0x5C98),c.f(0x8558),dict(c.e.bad)
if __name__=='__main__':
    K=[(n,*q) for q in dict.fromkeys(CAM+OL+FULL) for n in('20.19c','20.19e')]
    with Pool(8) as p: R={z[0]:z[1:] for z in p.map(one,K,1)}
    print('rpm, load | 20.19c, 20.19e: cam target | open-loop enrichment | boost target psi | duty | torque request')
    for q in dict.fromkeys(CAM+OL+FULL): print('  ',*q,'|',' | '.join('%.3f %.3f'%(R['20.19c',*q][i],R['20.19e',*q][i]) for i in range(5)))
    ok=[]; d=lambda i,*q:R['20.19e',*q][i]-R['20.19c',*q][i]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('X0',not any(z[5] for z in R.values()),'every function ran')
    say('X1',all(2.5<d(0,*q)<4 for q in CAM[:3]) and abs(d(0,*CAM[3]))<.1,'cam target +%.1f to +%.1f degrees at load 1.05 to 1.25, none at 1.6'%(min(d(0,*q) for q in CAM[:3]),max(d(0,*q) for q in CAM[:3])))
    edge=[min(q[1] for q in OL if R[n,*q][1]>0) for n in('20.19c','20.19e')]
    say('X2',edge==[.8,.85],'open loop at 3400 rpm starts at load %.2f with 20.19c and %.2f with 20.19e'%tuple(edge))
    say('X3',all(-2.1<d(2,*q)<-1.9 for q in FULL),'boost target at full torque request 2 psi lower, 3200 and 4400 rpm')
    import tested_cells_in_logs as T; a,b=T.TAB[T.T[3][0]]; P=a[0][0][-1]; v=[T.look(t,P,r) for t in(a,b) for r in(6000,6400)]
    say('X4',v[1]<80 and v[3]>300,'torque request table at full pedal, 6000 and 6400 rpm: %.0f %.0f before, %.0f %.0f now'%tuple(v))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
