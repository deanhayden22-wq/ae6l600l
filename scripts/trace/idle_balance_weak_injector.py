#!/usr/bin/env python3
"""Row 548: what the idle balance (item 225) learns with one injector 10 or 20 % off.  Torque of a cylinder from its lambda at idle (rough curve: 1.00 at 0.90, 0.97 at 1.00, 0.90 at 1.10, 0.78 at 1.20, 0.97 at 0.80); dip = missing torque x work / (J x speed), J = 0.18 and 0.30 kgm2, 190 Nm per g/rev.
The timing half 0x042B90 is run with the speed losses, the fuel half with a scatter.   idle_balance_weak_injector.py"""
import os,sys
from math import pi
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
def load():
    """the machine class of the item 225 script, without its checks"""
    s=open(os.path.join(H,'emu_idle_cylinder_balance.py')).read().split("\nR = ((")[0]; g={'__file__':os.path.join(H,'emu_idle_cylinder_balance.py'),'__name__':'x'}; exec(compile(s,'x','exec'),g); return g['M']
X=(.7,.8,.9,1.,1.1,1.2,1.3); Y=(.90,.97,1.,.97,.90,.78,.55)
def tq(l):
    i=min(len(X)-2,max(0,next((k for k in range(len(X)-1) if X[k+1]>=l),len(X)-2))); return Y[i]+(Y[i+1]-Y[i])*(l-X[i])/(X[i+1]-X[i])
if __name__=='__main__':
    K=load(); w=800*2*pi/60
    print('injector | J | lambda good, bad | speed loss of each cylinder rpm | timing trims deg')
    for f in(1.,.95,.9,.8,1.1,1.2):
        m=(3+f)/4; good,bad=.973*m,.973*m/f; t=[tq(bad),tq(good),tq(good),tq(good)]; mean=sum(t)/4
        for J in(.18,.3):
            d=[(mean-x)/mean*190*.25*pi/(J*w)*60/(2*pi) for x in t]; c=K(); c.idle(); c.b(0x8098,0x20); c.b(0x80B0,0); c.cyl(tuple(d)); c.run(0x42B90)
            print('%.0f %% | %.2f | %.3f, %.3f | %s | %s'%(100*f,J,good,bad,', '.join('%+.1f'%x for x in d),', '.join('%+.2f'%c.gf(0x320C+8*j) for j in range(4))))
