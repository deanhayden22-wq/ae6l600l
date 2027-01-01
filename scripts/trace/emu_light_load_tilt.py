#!/usr/bin/env python3
"""Row 341: can the program itself make the light load trims differ between warm and cold air?  Whole program with the simple engine of emu_fuel_learning_maf.py, 20.19e, closed loop at 10, 20 and 31 g/s with intake air at 10 and 45 C, coolant warm; and the same with a curve that reads 4 % too little."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as F
bits=F.bits
AT={10:(2100,.286),20:(2400,.5),31:(2700,.69)}
def one(k):
    g,iat,err=k; c=F.Fuel('20.19e',*AT[g],err); c.hold(0x6364,4,bits(float(iat))); c.flex=1.; c.run(14000)
    c.run(50000); v=[]; c.run(6000,lambda cc,t:v.append(sum(cc.trims()))); return k,sum(v)/len(v),c.b(0x7448),c.f(0x7D94),dict(c.e.bad)
if __name__=='__main__':
    with Pool(8) as p: R={k:x for k,*x in p.map(one,[(g,i,e) for g in AT for i in(10,45) for e in(1.,.96)],1)}
    print('g/s | intake air C | AFC + AFL % with the right curve | with a curve 4 % low | pulse us')
    for g in AT:
        for i in(10,45): print('  %d | %d | %+.1f | %+.1f | %.0f'%(g,i,R[g,i,1.][0],R[g,i,.96][0],R[g,i,1.][2]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('L0',all(x[1] for x in R.values()) and not any(x[3] for x in R.values()),'closed loop in every run, every function ran')
    d=max(abs(R[g,10,e][0]-R[g,45,e][0]) for g in AT for e in(1.,.96)); say('L1',d<.5,'intake air of 10 or 45 C: the trims differ by %.1f %% at most'%d)
    q=[R[g,i,.96][0]-R[g,i,1.][0] for g in AT for i in(10,45)]; say('L2',all(3.3<x<5 for x in q),'a curve 4 %% low shows as %+.1f to %+.1f %% in the trims, in every learned airflow range'%(min(q),max(q)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
