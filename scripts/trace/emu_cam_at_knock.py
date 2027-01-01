#!/usr/bin/env python3
"""Row 378: (1) in the whole program, load goes up from 0.5 to 1.5 (and 2.4) in 0.5 s at 3000 rpm: does the cam target or the timing run ahead of its map on the way?  (2) checks on cam_at_knock_in_logs.py.  Needs the raw logs."""
import glob,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cam_at_knock_in_logs as C,whole_car as W
from emu_knock_whole_program import volts
def ramp(k):
    n,b=k; st=lambda l:dict(rpm=3000.,pedal=1.8 if l<1 else 3.,map=400+l*300,maf=volts(n,l*50),speed=85.)
    c=W.Car(n,st(.5),force={0x6354:0.,0x6350:88.,0x6364:25.,0x971C:0,0x9704:0}); c.drive(8000); o=[]
    for i in range(150): c.state(st(.5+(b-.5)*min(1.,i/50))); c.drive(10); o.append((c.f(0x63F8),c.f(0x9244),c.f(0x7E90)))
    return k,o,dict(c.e.bad)
if __name__=='__main__':
    F=glob.glob('/home/dean/personal/ae6l600l/logs/*20.1[89]*/**/log0*.csv',recursive=True)
    with Pool(11) as p: a=p.map_async(C.rd,F,1); Q={z[0]:z[1:] for z in p.map(ramp,[(n,b) for n in('20.19c','20.19e') for b in(1.5,2.4)],1)}; R=[x for l in a.get() for x in l]
    w={}
    for (n,b),(o,_) in Q.items():
        d=[x[1]-C.cam(n,x[0],3000.) for x in o[3:]]; w[n,b]=max(d),min(d); print('   %s, load .5 to %.1f in 0.5 s: program\'s cam target minus map at the load of that moment %+.1f to %+.1f; target and timing at 0, 0.25, 0.5, 1.4 s:'%(n,b,min(d),max(d)),' '.join('%.1f/%.1f'%o[i][1:] for i in(0,25,50,140)))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    K=[x for x in R if x[1] and x[0]!='20.18']; up=[x for x in K if x[2]]; e=[x for x in R if x[1] and x[0]=='20.18' and x[2]]; m=C.__dict__['cam'] and (lambda v:sorted(v)[len(v)//2])
    say('C0',not any(b for _,b in Q.values()),'every function ran'); say('C1',all(a<2. for a,_ in w.values()),'the target never runs more than %.1f degrees ahead of the map in a load rise'%max(a for a,_ in w.values()))
    say('C2',sum(x[5]>3 for x in K)<.06*len(K),'%d of %d knock steps of 20.18a to 20.19e with the cam more than 3 degrees over its map'%(sum(x[5]>3 for x in K),len(K)))
    say('C3',m([x[5] for x in up])<0 and m([x[5] for x in e])<-3,'rising load: cam %+.1f against the map at the knock (20.18: %+.1f)'%(m([x[5] for x in up]),m([x[5] for x in e])))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
