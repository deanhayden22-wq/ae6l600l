#!/usr/bin/env python3
"""Row 384: what each step of the first drives after the 1000 cc/min swap shows for the usual mistakes.  Whole program, warm engine, copies of 20.19e in memory.
dead = real minus table dead time in us (+ = injector opens faster than the table says, rich); flow = real against set, %; left out = a group of the worksheet not done."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_dead_time_from_trims import C,K,J
M=J.W.M
CASE={'today, 20.19e as it is':('',0,0),'all right':('f124',0,0),'dead time table 0.2 ms too short':('f124',-200,0),'dead time table 0.1 ms too short':('f124',-100,0),'dead time table 0.1 ms too long':('f124',100,0),'dead time table 0.2 ms too long':('f124',200,0),
 'injectors 10 % smaller than set':('f124',0,-10),'injectors 10 % bigger than set':('f124',0,10),'left out: tables in ms (group 1)':('f24',0,0),'left out: ms axes (group 2)':('f14',0,0),'left out: numbers without a name (group 4)':('f12',0,0),'only Injector Flow Scaling done':('f',0,0)}
for g in {c[0] for c in CASE.values()}: M.ROMS['s'+g]=J.swap(g)
PT=(('idle',850,.25),('10 g/s',2000,.3),('28 g/s',2800,.6))
def one(n):
    g,d,f=CASE[n]; k=K if g else 1.; x=C('s'+g,850,.25,flex=k); x.dead,x.flow=d,f; o={}; x.run(45000)
    for p,rpm,load in PT: x.go(rpm,load); x.run(16000); v=[]; x.run(3000,lambda c,t:v.append(sum(c.trims()))); o[p]=sum(v)/len(v)
    tip=[0.]; last=[x.b(0x7C5C)]
    def e(c,t):
        b=c.b(0x7C5C)
        if b!=last[0]: tip[0]+=abs(b-last[0])*c.f(0x7C3C)/k/1000 if b else 0; last[0]=b
    x.go(2500,.35); x.run(4000); tip[0]=0; x.go(2600,1.0); x.run(1500,e); o['tip']=tip[0]
    y=C('s'+g,850,.25,flex=k); y.dead,y.flow=d,f; y.run(45000); y.go(4500,2.4); y.run(4000); o['full']=y.lam*y.f(0x7310); return n,o,{**x.e.bad,**y.e.bad}
if __name__=='__main__':
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(one,CASE,1)}
    b=R['all right'][0]; d=lambda n,p:R[n][0][p]-b[p]; print('mistake | AFC + AFL % at idle, 10 g/s, 28 g/s | throttle stab fuel, ms of the old injectors | first full pedal, lambda against asked % | the last four less "all right"')
    for n,(o,_) in R.items(): print('   %-44s | %+6.1f %+6.1f %+6.1f | %.2f | %+5.1f'%(n,*[o[p[0]] for p in PT],o['tip'],100*(o['full']-1)),'| %+5.1f %+5.1f %+5.1f | %+5.1f'%(*[d(n,p[0]) for p in PT],100*d(n,'full')))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('S0',not any(x[1] for x in R.values()),'every function ran'); say('S1',all(abs(d(n,'idle'))>1.8*abs(d(n,'28 g/s')) for n in CASE if 'dead' in n),'dead time: idle is off at least twice as much as 28 g/s')
    say('S2',all(abs(d(n,'idle')-d(n,'28 g/s'))<4 for n in CASE if '10 %' in n),'flow: within 4 points the same everywhere'); t='today, 20.19e as it is'; say('S3',all(abs(d(t,p))<1 for p in('idle','10 g/s','28 g/s')) and abs(d(t,'full'))<.01 and abs(d(t,'tip'))<.05,'all right = the car of today: trims, stab and full pedal')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
