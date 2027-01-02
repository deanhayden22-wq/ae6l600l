#!/usr/bin/env python3
"""Row 445: byte [5DB8].  Who writes it, what it does when it is 1, and whether the whole program ever sets it.  Nothing in rom/ is changed."""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K,emu_idle_whole_program as I,emu_editor_limits as M,change_and_compare as D,whole_car as W
from multiprocessing import Pool
from emu_plate_gate_and_timing import fork
N=('timing','torque request','boost target mm','plate','mixture factor')
def one(k):
    name,rpm,l=k; c=K.Knock(name,rpm,l); c.hold(0x6354,4,D.bits(90.)); seen=set(); c.drive(5000,lambda cc,t:seen.add((cc.b(0x5DB5),cc.b(0x5DB8)))); o=[]
    for h in(None,0x5DB8,0x5DB5):
        def f(c,h=h):
            if h: c.hold(h,1,1)
            c.drive(1000); v=dict(zip([n for n,*_ in D.OUT],D.see(c))); return [round(v[n],2) for n in N]
        o.append(fork(c,f))
    return k,sorted(seen),o
if __name__=='__main__':
    ok=[]
    def say(n,g,t): ok.append(bool(g)); print(n,'PASS' if g else 'FAIL',t)
    KS=[(n,r,l) for n in('stock','20.19e') for r,l in((2000,.6),(2800,1.),(4400,1.2),(4400,2.4),(5600,2.))]
    with Pool(8) as p: R=p.map(one,KS,1)
    print('columns:',', '.join(N)); never=True
    for k,s,(a,b,c) in R: never&=s==[(0,0)]; print(k,'normal',a,'| [5DB8] held at 1',b,'| [5DB5] held at 1',c)
    say('S0',never,'both bytes stay 0 for 5 s of every run')
    ok2=True
    for n in('stock','20.19e'):
        c=K.Knock(n,2800,1.); c.e.put(0x5DB8,1,1); c.drive(20); v=c.b(0x5DB8); c.e.call(0x15BFA); print(n,'put to 1 by hand: after 20 ms',v,'; after one call of the writer 0x015BFA',c.b(0x5DB8)); ok2&=c.b(0x5DB8)==0
    say('S1',ok2,'the writer stores 0'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
