#!/usr/bin/env python3
"""Plan row 917, item 1119: tip-in pulse of a pedal press from steady 3000 rpm, 20.19f and the newest 20.19g.  Whole program with the simple throttle plate of whole_car.py."""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import whole_car as W, files_19g
files_19g.put(W.M.ROMS)
def run(n,p0,p1,rpm=3000.,load=.6):
    st=dict(rpm=rpm,pedal=p0,map=430.,maf=1.95,speed=75.); c=W.Car(n,st,force={0x6354:90.}); c.drive(8000); a=(c.f(0x64D8),c.f(0x62DC)); m=[0,0,0]; c.state({**st,'pedal':p1})
    def e(c,t):
        m[0]=max(m[0],c.f(0x7C3C)); m[1]=max(m[1],c.f(0x62E4)); m[2]=max(m[2],0)
    c.drive(700,e); return a,(c.f(0x64D8),c.f(0x62DC)),m
if __name__=='__main__':
    for p0,p1 in ((1.3,2.2),(1.6,2.2),(1.9,2.6),(2.2,3.4)):
        for n in ('20.19f','20.19g newest'):
            a,b,m=run(n,p0,p1); print('%-14s pedal %5.1f -> %5.1f  plate %5.1f -> %5.1f  largest step %5.2f  amount %6.0f'%(n,a[0],b[0],a[1],b[1],m[1],m[0]),flush=True)
