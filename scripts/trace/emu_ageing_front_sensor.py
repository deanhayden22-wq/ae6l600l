#!/usr/bin/env python3
"""Row 311: a front oxygen sensor that reads wrong by 2 or 5 % or answers slowly, in the whole program with the simple engine of emu_fuel_learning_maf.py; 20.19e and stock.  About 3 minutes.
The rear sensor codes of the unconnected rear heater are held off, air since start is put at 5000 g, so that the rear trim may run."""
import math,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_fuel_learning_maf import Fuel,bits
QUIET={'P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138'}
class Aged(Fuel):
    """front sensor reads (true lambda + off) through an extra lag of `lag` ms; rear sensor 0.1 V lean .. 0.85 V rich, steep at lambda 1, lag 1 s; speed 80 km/h"""
    def __init__(s,name,rpm,load,off=0.,lag=0.,rear=True,amp=1.):
        s.off=off; s.lag=lag; s.amp=amp; s.rear=rear; s.seen=1.; s.cat=1.; s.rv=.6; super().__init__(name,rpm,load); [s.hold(a,1,0) for a in(0x9711,0x9712)] if rear else 0; s.hold(0x63D4,4,bits(5000.))
    def where(s,rpm,load): d=super().where(rpm,load); d['speed']=80.; return d
    def exhaust(s):
        super().exhaust(); s.seen+=(1+(s.lam-1)*s.amp-s.seen)/(1+s.lag); s.hold(0x653C,4,bits(max(.7,min(2.,s.seen+s.off))))
        if s.rear: s.cat+=(s.lam-s.cat)/1000; s.rv+=((.1+.75/(1+math.exp((s.cat-1)*400)))-s.rv)/200; s.hold(0x43FC,4,bits(s.rv))
AT={'cruise 20 g/s':(2000,.6),'28 g/s':(2800,.6)}
def one(k):
    n,at,off,lag,rear=k; c=Aged(n,*AT[at],off,lag,rear).warm(); o=[]; q=[]; tst=[0,0]; t0=c.t
    def each(cc,t):
        q.append(c.lam); tst[0]+=c.b(0x94B1)==1; tst[1]+=1
        if t%30000==0: o.append((t//1000,round(sum(q)/len(q),3),round(min(q),3),round(max(q),3),*[round(x,1) for x in c.trims()],round(c.f(0x77C8),3),round(c.rv,2),c.b(0x7448))); q.clear()
    c.run(180000,each); said=sorted({x for t,x in c.said(0)}-QUIET-{'P0230'})
    return k,o,said,(c.b(0x7912),round(c.f(0x7904),4)),c.learned(),dict(c.e.bad)
if __name__=='__main__':
    A_='cruise 20 g/s'; K=[(n,A_,o,0,True) for n in('20.19e','stock') for o in(0,.02,-.02,.05,-.05)]+[('20.19e',A_,0,300,True),('20.19e','28 g/s',.05,0,True)]
    with Pool(9) as p: Z=p.map(one,K,1)
    G={k:o for k,o,*_ in Z}; X={k:x for k,_,_,x,*_ in Z}; ok=[]
    print('rom, where, sensor error (lambda), extra lag ms | after 30, 60, 120, 180 s: true lambda, AFC, AFL, target, rear volts | rear trim allowed, its value | learned cells | new codes')
    for k,o,s,x,l,_ in Z: print('  ',*k[:4],'|',' | '.join('%.3f %.1f %.1f %.3f %.2f'%(q[1],*q[4:8]) for q in o if q[0]-o[0][0] in(0,30,90,150)),'|',*x,'|',l,'|',s)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    end=lambda n,off:G[n,A_,off,0,True][-1]; r=lambda n,off:end(n,off)[1]-end(n,0)[1]
    say('F0',not any(z[-1] for z in Z),'every function ran')
    say('F1',all(abs(r('20.19e',o)+o)<.004 for o in(.02,-.02,.05,-.05)),'20.19e: true lambda is wrong by the full sensor error after 3 minutes: '+str({o:round(r('20.19e',o),3) for o in(.02,-.02,.05,-.05)}))
    say('F2',all(x==(1,0) for k,x in X.items() if k[0]=='20.19e'),'20.19e: the rear trim is allowed and stays 0')
    say('F3',abs(r('stock',-.05))<.02 and X['stock',A_,-.05,0,True][1]<-.03,'stock: with a sensor that reads 5 %% rich the rear trim brings the engine back from lean, error left %.3f; reading lean it is slow, left %.3f'%(r('stock',-.05),r('stock',.05)))
    say('F4',not any(s for _,_,s,*_ in Z),'no code in 3 minutes')
    say('F5',abs(G['20.19e',A_,0,300,True][-1][1]-end('20.19e',0)[1])<.002,'a sensor slower by 0.3 s gives the same mixture at steady speed')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
