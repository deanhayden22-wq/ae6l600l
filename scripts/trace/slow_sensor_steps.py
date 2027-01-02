#!/usr/bin/env python3
"""Row 510: quick changes of load with an airflow curve that is 5 % wrong at the higher flow, so that closed loop has work to do; the exhaust / sensor answer 1, 2, 3 and 4 times as slow (delay and lag).  Engine model of item 480, 20.19e.   slow_sensor_steps.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as FL
class Car(FL.Fuel):
    lag=1.
    def exhaust(s):
        a=s.lam; super().exhaust(); s.true_now=s.out if hasattr(s,'out') else 1.; s.lam=a+(s.lam-a)/s.lag; s.hold(0x653C,4,FL.bits(max(.7,min(2.,s.lam))))
def run(k):
    slow,lag,wrong=k; c=Car('20.19e',2400,.4).warm(); c.hold(0x6354,4,0); c.run(60000); c.slow=slow; c.lag=lag; lo,hi=(2400,.4),(3000,.8); A=[]; out=[]
    for i in range(10):
        r,l=hi if i%2==0 else lo; c.err=wrong if i%2==0 else 1.; n=20
        r0,l0=lo if i%2==0 else hi; e0=1. if i%2==0 else wrong; e1=c.err; A=[]
        for j in range(1,n+1): c.err=e0+(e1-e0)*j/n; c.go(r0+(r-r0)*j/n,l0+(l-l0)*j/n); c.run(20,lambda cc,t:A.append((cc.true_now,cc.trims()[0])))
        c.run(3600,lambda cc,t:A.append((cc.true_now,cc.trims()[0]))); out.append(A)
    last=[x for a in out[4:] for x in a]; L=[x[0] for x in last]; base=sorted(L)[len(L)//2]; f=[x[1] for x in out[-2][-1500:]]
    return k,base,min(L),max(L),sum(abs(x/base-1)>.03 for x in L)/len(L)*100,max(f)-min(f)
if __name__=='__main__':
    J=[(s,l,w) for w in(1.,.95,.90) for s,l in((1.,1.),(2.,1.),(1.,3.),(2.,3.),(4.,6.))]
    print('delay x, lag x, airflow curve at the higher flow | middle lambda, lowest, highest, % of time over 3 % off, AFC swing in the last steady 1.5 s')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for k,*r in p.imap(run,J,1): print(k,'| %.3f %.3f %.3f  %.1f %%  %.1f'%tuple(r),flush=True)
