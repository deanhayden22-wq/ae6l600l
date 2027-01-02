#!/usr/bin/env python3
"""Row 535: the neutral, clutch or brake switch stuck in the places item 724 left out, whole program of 20.19e: a real start at 20 C and 80 C coolant (engine model of emu_real_start.py), walking speed in first gear, and rolling to a stop.
Codes: everything the program says in a run with a switch stuck and not in the run without.   stuck_switch_slow.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_real_start as RS,stuck_switch as Q
SW={'neutral at "in gear"':(0x65C0,0),'neutral at "neutral"':(0x65C0,1),'clutch at "pressed"':(0x65D0,1),'clutch at "up"':(0x65D0,0),'brake at "pressed"':(0x5FC4,1)}
S=Q.S; W=Q.W
CREEP=S(1200,9.,1.10,300.,5.); CRAWL=S(1000,7.,1.,270.,3.6)
# rolling to a stop: in gear down to 1300 rpm, then clutch down and the speed falls to 0 (rpm 850)
ROLL=[({**S(1800-10*i,40.-.22*i,1.,210.,4.),},40) for i in range(50)]
def start(t,sw):
    c=RS.Start(start=t); c.hold(0x65C0,1,1); c.hold(0x65D0,1,1)      # started in neutral with the clutch down, clutch up 3 s later
    if sw: c.hold(SW[sw][0],1,SW[sw][1])
    o=[]; top=[0]; low=[9e9]
    def f(cc,x):
        s=(x-c.t00-1200)
        if s==3000 and not(sw and SW[sw][0]==0x65D0): cc.hold(0x65D0,1,0)
        if s>300: top[0]=max(top[0],cc.true)
        if s>3000: low[0]=min(low[0],cc.true)
        if s in(1000,3000,10000,25000): o.append((s//1000,round(cc.true),round(cc.f(0x7E90),1),round(cc.f(0x62DC)/.84,1),round(14.7/cc.f(0x7310),2)))
    c.run(1200); c.run(25100,f); return o+[('top, low',round(top[0]),round(low[0]))],sorted({q for _,q in c.said(0)})
def drive(where,sw):
    c=W.Car('20.19e',CREEP,gear=1,force={**Q.M.WARM,0x653C:1.,0x6552:1,0x65C0:0,0x65D0:0,0x5FC4:0,0x65BE:0})
    def put(a,v): c.e.c.flen[a]=1; c.e.c.fval[a]=v; c.e.put(a,1,v)
    stuck=SW[sw][0] if sw else None
    if sw: put(*SW[sw])
    c.drive(45000)
    if where=='creep with a little pedal': c.drive(10000)
    elif where=='creep without pedal': c.state(CRAWL); c.drive(10000)
    else:
        for st,ms in ROLL: c.state(st); c.drive(ms)
        if stuck!=0x65D0: put(0x65D0,1)
        if stuck!=0x5FC4: put(0x5FC4,1)
        c.state(S(900,8.,1.,260.,3.6)); c.drive(1500)
        if where!='rolling, clutch down': c.state(S(850,0.,1.,260.,3.5)); c.drive(3000)
    return Q.see(c),sorted({q for _,q in c.said(0)})
def run(k):
    w,sw=k; return k,(start(float(w[6:-2]),sw) if w.startswith('start') else drive(w,sw))
if __name__=='__main__':
    P=('start 20 C','start 80 C','creep with a little pedal','creep without pedal','rolling, clutch down','stopped after rolling'); J=[(w,s) for w in P for s in(None,*SW)]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p: R=dict(p.imap_unordered(run,J,1))
    for w in P:
        b,cb=R[w,None]; print('\n'+w,'| all right:',b if w.startswith('start') else ', '.join('%s %g'%(o[0],x) for o,x in zip(Q.OUT,b))+', channels cut %d'%b[9])
        for s in SW:
            v,q=R[w,s]; d=([str(v)] if v!=b else []) if w.startswith('start') else ['%s %+g'%(o[0],round(x-y,2)) for o,x,y in zip(Q.OUT,v,b) if abs(x-y)>o[2]]+(['channels cut %d'%v[9]] if v[9]!=b[9] else [])
            n=[x for x in q if x not in cb]; print('   %s: %s%s'%(s,', '.join(d) or 'no difference',', more codes %s'%n if n else ''))
