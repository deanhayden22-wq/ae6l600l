#!/usr/bin/env python3
"""Row 544: four leaks with the engine model of row 287: a split hose before the turbo (air that the airflow sensor does not see), a hole between turbo and throttle or in the manifold, and an exhaust leak before the front sensor.
Air through a hole = 0.6 x area x flow at the pressures on both sides; before the turbo the suction is 3 kPa at 200 g/s, rising with the square.  Exhaust leak: the sensor reads 6 % lean at idle, 2 % at 10 g/s and nothing from 28 g/s on (an assumption: pulses suck air in at low flow).
One minute per point for the trims, then full pedal.  True lambda is what the engine burns; the sensor sees the same except with the exhaust leak.   leaks.py [workers]"""
import os,sys
from math import sqrt
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as F,one_cylinder_missing as O
ATM=99.
def hole(mm,hi,lo):
    """g/s from hi to lo (kPa) through a round hole of mm"""
    if hi<=lo: return 0.
    a=.6*3.1416*(mm/2000)**2; r=max(.528,lo/hi); return a*hi*1000/sqrt(287*300)*sqrt(7*(r**1.4286-r**1.7143))*1000
PT={**{k:v for k,v in O.AT.items()},'full pedal 4500 rpm':(4500,2.4)}
def press(load): return min(1700.,150+load*600)*.13332
KIND=('none','hose before the turbo, 20 mm','turbo to throttle, 5 mm','manifold, 3 mm','exhaust before the sensor')
class Leak(F.Fuel):
    kind='none'
    def where(s,rpm,load):
        g=load*rpm/60; p=press(load); up=max(p,ATM) if load>1 else ATM; k=s.kind; d=0.
        if k.startswith('hose'): d=-hole(20,ATM,ATM-3*(g/200)**2)
        elif k.startswith('turbo'): d=hole(5,up,ATM)
        elif k.startswith('manifold'): d=hole(3,p,ATM)-hole(3,ATM,p)
        s.d=d; x=super().where(rpm,load); x['maf']=F.volts(s.name,max(.8,g+d)); s.bias=({'idle':1.06}.get('idle') if g<6 else 1.02 if g<20 else 1.) if k.startswith('exhaust') else 1.; return x
    bias=1.
    def exhaust(s): super().exhaust(); s.hold(0x653C,4,F.bits(max(.7,min(2.,s.lam*s.bias))))
def one(k):
    kind,at=k; c=Leak('20.19e',*PT[at if at!='full pedal 4500 rpm' else 'cruise 43 g/s, 4000 rpm']).warm(); c.kind=kind
    if at.startswith('full'): c.run(4000); c.go(4500,2.4); c.run(4000)
    else: c.go(*PT[at]); c.run(60000)
    return k,c.d,*c.trims(),c.out,c.f(0x63F8),c.f(0x7E90)
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p: R={k:v for k,*v in p.imap_unordered(one,[(k,a) for k in KIND for a in PT],1)}
    for a in PT:
        b=R['none',a]; print('\n'+a+': airflow %.1f g/s'%(PT[a][0]*PT[a][1]/60))
        for k in KIND: d,x,y,l,ld,t=R[k,a]; print('   %-30s sensor sees %+.1f g/s | AFC %+.1f AFL %+.1f | true lambda %.3f | load at the same pressure %+.1f %% | timing %.1f'%(k,d,x,y,l,100*(ld/b[4]-1),t))
