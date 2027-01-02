#!/usr/bin/env python3
"""Rows 502 and 506: a fuel that needs more of it (flex over 1: true lambda higher at the same pulse), a front oxygen sensor that reads off, or an exhaust that answers slowly.  Whole program of 20.19e with the engine model of emu_fuel_learning_maf.py: front sensor = true lambda after the exhaust delay.
Normal fuel until the trims are settled, then the change; three places (10, 28, 43 g/s) in turn as in a drive, then open loop in boost at 3300 rpm / load 1.5.
AFC and AFL in %, true lambda against the one the ECU wants.   other_fuel_and_sensor_error.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as FL
CASES=[('same fuel',1.,0.,1.),('needs 3 % more',1.03,0.,1.),('needs 6 % more',1.06,0.,1.),('needs 10 % more',1.10,0.,1.),('needs 3 % less',.97,0.,1.),
       ('sensor reads 1 % lean',1.,.01,1.),('sensor reads 2 % lean',1.,.02,1.),('sensor reads 3 % lean',1.,.03,1.),('sensor reads 2 % rich',1.,-.02,1.),('exhaust twice as slow',1.,0.,2.)]
class Car(FL.Fuel):
    off=0.
    def exhaust(s):
        super().exhaust()
        if s.off: s.hold(0x653C,4,FL.bits(max(.7,min(2.,s.lam*(1+s.off)))))
def run(k):
    n,flex,off,slow=k; c=Car('20.19e',2800,.6).warm(); c.hold(0x6354,4,0); c.run(60000); o=[('before',*c.trims(),c.lam)]
    c.flex*=flex; c.off=off; c.slow=slow; t0=c.t; half=[None]
    goal=100*(flex-1) if off==0 else 100*off; A=[]
    def each(cc,t):
        a,b=cc.trims()
        if half[0] is None and abs(goal)>.5 and abs(a+b-sum(o[0][1:3])-goal)<.25*abs(goal): half[0]=(t-t0)/1000
        if (t-t0)%100==0: A.append(a)
    for where,(r,l),sec in(('28 g/s, 10 s',(2800,.6),10),('28 g/s, 60 s',(2800,.6),50),('28 g/s, 180 s',(2800,.6),120),('10 g/s, 90 s',(2000,.3),90),('43 g/s, 90 s',(4000,.65),90)):
        c.go(r,l); A.clear(); c.run(sec*1000,each); o.append((where,*c.trims(),c.lam)); sw=max(A[-100:])-min(A[-100:])
    c.go(3300,1.5); c.run(6000); o.append(('boost 3300 / 1.5',*c.trims(),c.lam)); want=1/c.f(0x7310)
    return k,o,half[0],c.learned(),want,sw
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for k,o,h,L,want,sw in p.imap(run,CASES,1):
            print('\n%s: 3/4 of it taken up after %s s; learned cells %s %%; AFC swing at the end %.1f %%'%(k[0],h,L,sw)); [print('   %-18s AFC %+5.1f  AFL %+5.1f  true lambda %.3f%s'%(*x,'  (14.7 x = %.2f)'%(14.7*x[3]) if 'boost' in x[0] else '')) for x in o]; print('   fuel factor there %.3f'%(1/want),flush=True)
