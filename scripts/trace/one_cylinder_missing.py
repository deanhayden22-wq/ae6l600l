#!/usr/bin/env python3
"""Row 530: one of four cylinders gives no power because it gets no fuel (dead injector) or no spark, whole program of 20.19e with the engine model of row 287.
The front sensor then sees the air of four cylinders with the fuel of three: lambda x 4/3 (for a dead coil the sensor also sees unburnt fuel; what it reads then is not known, here taken as the same).
Shown: trims, lambda in the three good cylinders, closed loop, codes; then a full pedal pull with what was learned.   one_cylinder_missing.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as F
AT={'idle air, 850 rpm':(850,.25),'cruise 10 g/s, 2000 rpm':(2000,.3),'cruise 28 g/s, 2800 rpm':(2800,.6),'cruise 43 g/s, 4000 rpm':(4000,.65)}
def run(k):
    at,part=k; c=F.Fuel('20.19e',*AT[at]).warm(); c.run(8000); c.said(0); c.flex*=part; o=[]; t0=c.t if hasattr(c,'t') else None; n=0
    for s in(1,5,15,30,60,120):
        c.run((s-n)*1000); n=s; a,b=c.trims(); o.append((s,round(a,1),round(b,1),round(c.lam,3),round(c.out/part,3),c.b(0x7448),c.b(0x7D80)&15))
    q=sorted({x for _,x in c.said(0)}); L=c.learned(); c.go(4500,2.4); c.run(3000); a,b=c.trims()
    return k,o,q,L,(round(a,1),round(b,1),round(c.out/part,3),round(c.f(0x7310),3),c.b(0x7D80)&15,round(c.f(0x7E90),1),round(c.f(0x5CA4)/51.715-14.4,1))
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for (at,part),o,q,L,P in p.imap(run,[(a,x) for a in AT for x in(1.,4/3)],1):
            print('\n%s, %s: codes said %s, learned %s %%'%(at,'one cylinder missing' if part>1 else 'all four',q,L))
            if part>1:
                for r in o: print('   after %3d s: AFC %+.1f AFL %+.1f %%, sensor lambda %.3f, in the good cylinders %.3f, closed loop %d, channels cut %d'%r)
            print('   then full pedal 4500 rpm load 2.4: AFC %+.1f AFL %+.1f %%, lambda in the good cylinders %.3f, fuel factor %.3f, channels cut %d, timing %.1f, boost target %.1f psi'%P)
