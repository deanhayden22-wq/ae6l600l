#!/usr/bin/env python3
"""Row 543: is every dead firing of one cylinder counted by the misfire test?  The detector chain 0x0758DE of row 137 (emu_misfire_detection.py), fed with a speed trace worked out from engine torque.
One firing gives T x pi of work (T = mean torque, 190 Nm per g/rev as in row 288); without it the engine loses dw = T x pi / (J x w).  J = 0.18 kgm2 (clutch down) and 0.30 (gear in, soft driveline; a guess).  The three others bring the speed back.  100 cycles; learned values neutral.   dead_cylinder_detected.py"""
import os,sys
from math import pi
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_misfire_detection as E
from emu_torque_self_tests import A
F=E.F
P=[(750.,.25,250.,0.,1),(1500.,.3,300.,60.,0),(2000.,.3,300.,60.,0),(2000.,.75,600.,60.,0),(3000.,.4,400.,60.,0),(3000.,1.5,1100.,60.,0),(4000.,2.,1500.,60.,0),(6500.,2.2,1700.,60.,0)]
def trace(a):
    (rpm,load,mapp,kmh,neu),J,part=a; w=rpm*2*pi/60; d=190*load*pi/(J*w)*60/(2*pi)*part; e=E.new(rpm,load,mapp,kmh,neu); v=rpm; h=[rpm]*6; tot=[0]*4; old=[0]*4; rough=0; r0=0
    for i in range(440):
        if i>=40: v+=-.75*d if i%4==0 else .25*d
        h=[v]+h[:5]
        for k,x in enumerate(h): e.write(A(0x4330+4*k),4,F(x))
        e.write(A(0x4330+60),1,i%4); e.write(A(0x4330+61),1,0); E.call(e,0x758DE)
        n=[e.read(A(x),1) for x in E.CNT]; tot=[t+max(0,b-a) for t,a,b in zip(tot,old,n)]; old=n; r=e.read(A(0x9FC9),1); rough+=max(0,r-r0); r0=r
    return a,round(d),tot,rough
if __name__=='__main__':
    with Pool(3) as p:
        print('rpm, load | J | part of the torque missing | dip rpm | counted for cylinders 1 to 4 in 100 cycles | rough passes')
        for (q,J,s),d,t,r in p.imap(trace,[(q,J,s) for q in P for J,s in((.18,1.),(.3,1.),(.3,.5),(.3,.25))],1): print('%.0f %.2f | %.2f | %.0f %% | %d | %s | %d'%(q[0],q[1],J,100*s,d,t,r),flush=True)
