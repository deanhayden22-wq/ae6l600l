#!/usr/bin/env python3
"""Row 398: which fault makes the mixture 5 % leaner in open loop and leaves the closed loop trims alone, as in 12-9 log0005 after the stop at Concord?
Each made-up fault comes on in the whole program (20.19e, warm, closed loop and exhaust of emu_fuel_learning_maf.py) after 40 s of closed loop cruise: 3350 rpm, load 0.72; a minute later the pedal goes to load 1.0, open loop.
Every fault is set so that open loop would be about 5 % lean without any learning.  Compared with a run without fault."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_fuel_learning_maf import Fuel,bits
RPM,CL,OL=3350,.72,1.0
CASE={'no fault':{},'all injectors give 5 % less (pressure, fuel)':{'flow':.95},'5 % less only while the pump is asked for 100 %':{'flow100':.95},'injectors open 0.29 ms later than the table says':{'dead':-.29},
 'airflow signal 5 % low everywhere':{'air':1.05},'airflow signal 5 % low above 50 g/s only':{'air50':1.05},'oil or fuel vapour that used to come along is gone':{'vapour':-.05},'both sensors show only 60 % of the distance from 14.7':{'gain':.6},'both sensors read 5 % lean':{'shift':.05}}
class X(Fuel):
    fault={}
    def exhaust(s):
        k=s.fault; pw=s.f(0x7D94); g=s.true*s.rpm/60; duty=s.f(0x8354); air=s.true*k.get('air',1.)*(k.get('air50',1.) if g>50 else 1.)
        fuel=(pw+1000*k.get('dead',0))*k.get('flow',1.)*(k.get('flow100',1.) if duty>99 else 1.)+k.get('vapour',0.)*5800*(RPM/max(s.rpm,500.))
        s.pipe.append(air*4916*s.f(0x7BC4)*s.flex/fuel if pw>200 else 1.3)
        while len(s.pipe)>s.slow*(60+1500/g): s.out=s.pipe.popleft(); s.lam+=(s.out-s.lam)/60
        s.read=1+(s.lam-1)*k.get('gain',1.)+k.get('shift',0.); s.hold(0x653C,4,bits(max(.7,min(2.,s.read))))
def one(n):
    c=X('20.19e',RPM,CL); c.warm(); c.run(40000); c.fault=CASE[n]; c.run(60000); v=[]; c.run(6000,lambda cc,t:v.append((sum(cc.trims()),cc.read,cc.lam))); a=[sum(x)/len(v) for x in zip(*v)]; on=c.b(0x7448); afl=c.trims()[1]
    c.go(RPM,OL); c.run(3000); w=[]; c.run(3000,lambda cc,t:w.append((cc.read*cc.f(0x7310),cc.lam*cc.f(0x7310)))); b=[sum(x)/len(w) for x in zip(*w)]; return n,a,afl,on,b,c.b(0x7448),c.f(0x8354),dict(c.e.bad)
if __name__=='__main__':
    with Pool(len(CASE)) as p: R={z[0]:z[1:] for z in p.map(one,CASE,1)}
    o=R['no fault']; print('closed loop at start and open loop at end, by program:',sorted({(r[2],r[4]) for r in R.values()}),'| pump % in open loop',sorted({round(r[5]) for r in R.values()}))
    print('fault | change of AFC + AFL in closed loop % (learned part) | open loop: wideband over command, change % | real mixture, change %'); D={}
    for n,r in R.items(): D[n]=(r[0][0]-o[0][0],r[1]-o[1],100*(r[3][0]/o[3][0]-1),100*(r[3][1]/o[3][1]-1)); print('  %-52s | %+5.1f (%+.1f) | %+5.1f | %+5.1f'%(n,*D[n]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('E0',all(r[2]==1 and r[4]==0 for r in R.values()) and not any(r[6] for r in R.values()),'closed loop, then open loop in every run; every function ran')
    fit=[n for n,d in D.items() if d[2]>2.5 and abs(d[0])<1.5]; say('E1',fit,'these look like the log (open loop over 2.5 %% leaner, trims within 1.5 %%): %s'%fit)
    say('E2',all(abs(D[n][0])>2.5 for n in D if n not in fit and n!='no fault'),'all the others move the closed loop trims by more than 2.5 %'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
