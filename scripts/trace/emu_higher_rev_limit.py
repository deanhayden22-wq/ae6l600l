#!/usr/bin/env python3
"""Row 316: 7000 / 6980 rpm in copies of 20.19e in memory: the limit alone, and with the pedal maps held at 350 up to 7000 rpm.  Nothing in rom/ is changed.  About 1 minute."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,rom_checksum,whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI
D=defs.load(); ATM=14.4; QUIET={'P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138','P0230'}
def limit(r):
    for a in(0xCC500,0xCC508,0xCC510): r[a:a+8]=struct.pack('>2f',7000.,6980.)
def pedal(r):
    for n in('Sport','Sport Sharp','Intelligent'):
        t=D.get('Requested Torque (Accelerator Pedal) SI-DRIVE '+n); nx=t.shape[1]; w=t.byte_length//t.n_cells; row=r[t.address+14*nx*w:t.address+15*nx*w]      # the 6400 rpm row copied to 6700 and 7000
        for y in(15,16): r[t.address+y*nx*w:t.address+(y+1)*nx*w]=row
def make(*f):
    r=bytearray(M.ROMS['20.19e']); [g(r) for g in f]; return bytes(rom_checksum.fix(r))
V={'20.19e':lambda:M.ROMS['20.19e'],'limit only':lambda:make(limit),'limit and pedal':lambda:make(limit,pedal)}
RPM=(6000.,6300.,6500.,6600.,6700.,6800.,6900.,6990.,7010.)
NAMES=('request','plate','target psi','duty','timing','AFR','injector open %','MAF g/s','load','cam target','cut')
def go(v):
    n='20.19e'; o={}
    def st(ped,r,p): return dict(rpm=r,pedal=ped,map=(p+ATM)*PSI,maf=volts(n,min(440.,.095*(p+ATM)*r/60)),speed=19.6*r/1000)
    c=W.Car(n,st(1.15,2500.,-5.),rom=V[v](),gear=3,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(48000); t0=c.t
    for r in RPM:
        for _ in range(12): p=max(0.,min(20.,c.f(0x5CA4)/PSI)); c.state(st(4.4,r,p)); c.drive(150)
        o[r]=(round(c.f(0x8558)),round(c.f(0x8CE0)),round(c.f(0x5CA4)/PSI,1),round(c.f(0x5C98)),round(c.f(0x7E90),1),round(14.7/c.f(0x7310),1),round((c.f(0x7D94)+.25*c.e.raw(0x4280,4))*r/1200000),round(c.f(0x63C4)),round(c.f(0x63F8),2),round(c.f(0x9244),1),c.b(0x7D80)&15)
    return v,o,sorted({q for t,q in c.said(t0)}-QUIET),dict(c.e.bad)
if __name__=='__main__':
    with Pool(3) as p: Z=p.map(go,V,1)
    G={v:o for v,o,*_ in Z}; ok=[]; print('version, rpm |',', '.join(NAMES))
    for v,o,s,b in Z:
        for r in RPM: print('  %-16s'%v,'%d'%r,'|',*o[r])
        print('     codes:',s)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    a,b,c=G['20.19e'],G['limit only'],G['limit and pedal']
    say('H0',not any(z[3] for z in Z),'every function ran')
    say('H1',a[6800.][-1]==15 and b[6990.][-1]==0 and b[7010.][-1]==15 and c[6990.][-1]==0 and c[7010.][-1]==15,'cut from 6700 as is, from 7000 in both copies')
    say('H2',b[6800.][1]<40 and b[6800.][2]<2,'limit alone: at 6800 rpm the plate is at %d %% and the target at %.1f psi, so there is no gain'%b[6800.][1:3])
    say('H3',c[6800.][0]>300,'with the pedal maps held up: request %d, target %.1f psi, duty %d at 6800 rpm'%(c[6800.][0],*c[6800.][2:4]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
