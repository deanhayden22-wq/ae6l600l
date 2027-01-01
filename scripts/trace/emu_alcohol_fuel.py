#!/usr/bin/env python3
"""Row 318: fuel that needs 3.5 % more mass for the same air (10 % alcohol) in the whole program with the simple engine of emu_fuel_learning_maf.py; lambda 1 is the reference, as the sensors see it.  About 3 minutes."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_fuel_learning_maf import Fuel
N='20.19e'; AT={'idle air 3 g/s':(850,.25),'10 g/s':(2000,.3),'28 g/s':(2800,.6),'43 g/s':(4000,.65)}
def cell(k):
    at,need=k; c=Fuel(N,*AT[at]).warm(); c.flex*=need; a=[]
    def e(cc,t):
        if (t-t0)%10000==0: a.append((round(c.lam,3),*[round(x,1) for x in c.trims()]))
    t0=c.t; c.run(60000,e); return k,a,c.learned(),c.b(0x7448)
def full(k):
    learn,need=k; c=Fuel(N,*AT['28 g/s']).warm(); c.flex*=need
    if learn: c.run(40000)
    if learn>1: c.go(*AT['43 g/s']); c.run(40000)
    c.go(4500,2.8); c.run(5000); return k,round(c.lam,3),round(14.7/c.f(0x7310),2),round(100*c.f(0x7878),1),c.learned()
if __name__=='__main__':
    with Pool(9) as p: A=p.map_async(cell,[(a,n) for a in AT for n in(1.,1.035)],1); B=p.map_async(full,[(l,n) for l in(0,1,2) for n in(1.,1.035)],1); A,B=A.get(),B.get()
    G={k:(a,l,c) for k,a,l,c in A}; F={k:x for k,*x in B}; ok=[]
    print('airflow, fuel needed | every 10 s: lambda, AFC, AFL | learned cells | closed loop'); [print('  ',*k,'|',*a,'|',l,'|',c) for k,a,l,c in A]
    print('full pedal at 4500 rpm: learned before (0 nothing, 1 the 23 to 40 g/s cell, 2 that and the cell over 40), fuel needed | lambda, command, AFL, cells'); [print('  ',*k,'|',*x) for k,*x in B]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    warm=[a for a in AT if G[a,1.035][2]]
    say('E1',all(abs(G[a,1.035][0][-1][0]-G[a,1.][0][-1][0])<.004 for a in warm),'closed loop takes care of all of it: '+str({a:(G[a,1.035][0][-1][0],G[a,1.][0][-1][0]) for a in warm}))
    d={l:round(F[l,1.035][0]/F[l,1.][0]-1,3) for l in(0,1,2)}
    say('E2',d[0]>.03 and d[1]>.03 and d[2]<.012,'full pedal: leaner by %s; only a learned cell over 40 g/s covers it'%d)
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
