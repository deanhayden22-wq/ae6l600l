#!/usr/bin/env python3
"""Rows 525 and 527: a pedal press with a sensor that reads wrong, or with a cold engine.  Whole program of 20.19e with the simple engine of row 287 (lambda = true air / fuel; no fuel film on the walls, so only differences between runs count).
40 s closed loop at 2800 rpm / load 0.6, then to load 1.8 within 0.3 s, rpm +600 per second.   press_wrong_sensor.py sensor|cold [workers]"""
import os,sys
from collections import deque
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as F
T=(0,50,100,150,200,300,400,600,800,1000,1500,2500)
CASES={'sensor':[('all right',{}),('airflow 5 % high',{'err':1.05}),('airflow 5 % low',{'err':.95}),('airflow 100 ms late',{'late':100}),('pressure 0.3 psi high',{'dp':15.5}),('pressure 0.3 psi low',{'dp':-15.5}),('pressure 100 ms late',{'plate':100})],
 'cold':[('coolant %d C'%t,{'ect':float(t)}) for t in(85,60,40,20)]}
class Car(F.Fuel):
    def put(s,rpm,load):
        o=s.case; s.true=load; s.qa.append(load); s.qm.append(150+load*600)
        late=lambda q,n: q[-1-min(n,len(q)-1)]
        s.state({'rpm':float(rpm),'speed':rpm/35.,'pedal':s.ped,'map':min(1700.,late(s.qm,o.get('plate',0))+o.get('dp',0.)),'maf':F.volts(s.name,late(s.qa,o.get('late',0))*o.get('err',1.)*rpm/60)})
def run(k):
    n,o=k; c=Car('20.19e',2800,.6,1.); c.case=o; c.qa=deque(maxlen=400); c.qm=deque(maxlen=400); c.ped=1.5
    if 'ect' in o:
        for a in(0x6350,0x4144): c.hold(a,4,F.bits(o['ect']))
    c.put(2800,.6); c.run(14000); c.flex*=1/(o.get('err',1.)*c.f(0x7310))/c.out; c.run(26000,lambda cc,t:c.put(2800,.6) if t%50==0 else None)
    s=c.trims(); t0=c.t if hasattr(c,'t') else 0; L=[]
    def f(cc,t):
        e=len(L); c.ped=3.4; c.put(2800+.6*e,.6+1.2*min(1.,e/300)); L.append((c.out,c.f(0x7310),c.f(0x76D4),c.f(0x7E90),c.f(0x805C),c.f(0x63F8),c.f(0x7BCC),c.b(0x7C5C),c.f(0x7C3C)))
    c.run(2600,f); return n,s,L
if __name__=='__main__':
    w=sys.argv[1]
    with Pool(int(sys.argv[2]) if len(sys.argv)>2 else 4) as p: R=p.map(run,CASES[w],1)
    b=R[0][2]; m=lambda L,a,z: sum(x[0] for x in L[a:z])/(z-a)
    for n,s,L in R:
        print('\n%s: trims before the press AFC %+.1f AFL %+.1f %% | mean lambda 0-0.3 s %.3f, 0.3-1 s %.3f, 1-2.5 s %.3f; against "%s" %+.1f %+.1f %+.1f %% (+ = leaner)'%(n,*s,m(L,0,300),m(L,300,1000),m(L,1000,2500),R[0][0],*(100*(m(L,*z)/m(b,*z)-1) for z in((0,300),(300,1000),(1000,2500)))))
        for t in T: print('  %4d ms lambda %.3f | fuel factor %.3f AFC %.3f timing %5.1f tip-in pull %5.1f load %.2f after-cut term %.2f | tip-in pulses %d amount %.0f'%(t,*L[t]))
