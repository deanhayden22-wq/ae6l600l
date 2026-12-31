#!/usr/bin/env python3
"""Row 320: full pedal with the boost the logs show while the turbo spools (20.19c): which number holds the duty.  One table at a time is moved in a copy in memory.  About 1 minute.  Logs: spool_duty_in_logs.py."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,rom_checksum,whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI
D=defs.load(); ATM=14.4; RUN=((2400.,-1.),(2600.,-.7),(2800.,-.3),(3000.,1.8),(3200.,3.),(3400.,5.4),(3700.,9.))
def scale(name,k,cap=1e9):
    def f(r):
        t=D.get(name); w=t.byte_length//t.n_cells
        for a in range(t.address,t.address+t.byte_length,w):
            if w==4: v=struct.unpack('>f',r[a:a+4])[0]; r[a:a+4]=struct.pack('>f',min(cap,v*k))
            else: r[a:a+w]=min(256**w-1,round(int.from_bytes(r[a:a+w],'big')*k)).to_bytes(w,'big')
    return f
V={'as is':[],'cap 80 to 100':[scale('Max Wastegate Duty Limit Post-Compensation',1.25,100.)],'Max Wastegate Duty +10 %':[scale('Max Wastegate Duty_',1.1)],'both':[scale('Max Wastegate Duty Limit Post-Compensation',1.25,100.),scale('Max Wastegate Duty_',1.1)],'Initial Wastegate Duty +10 %':[scale('Initial Wastegate Duty_',1.1)]}
def go(v):
    r=bytearray(M.ROMS['20.19c']); [f(r) for f in V[v]]; o=[]
    def st(ped,n,p): return dict(rpm=n,pedal=ped,map=(p+ATM)*PSI,maf=volts('20.19c',.075*(p+ATM)*n/60),speed=19.6*n/1000)
    c=W.Car('20.19c',st(1.15,2200.,-6.),rom=bytes(rom_checksum.fix(r)),gear=3,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(40000)
    for n,p in RUN: c.state(st(4.4,n,p)); c.drive(700); o.append((round(c.f(0x5C98)),round(c.f(0x5CC4)),round(c.f(0x5CAC),1),round(c.f(0x5CB0),1),round(c.f(0x5CA4)/PSI,1),round(c.f(0x8CE0))))
    return v,o,dict(c.e.bad)
if __name__=='__main__':
    with Pool(5) as p: Z=p.map(go,V,1)
    G={v:o for v,o,_ in Z}; ok=[]; print('version | at rpm (boost psi): duty, duty limit, P, I, target psi, plate')
    for v,o in G.items(): print('  %-28s'%v,'|',' | '.join('%d (%.1f): %s'%(*r,', '.join(map(str,x))) for r,x in zip(RUN,o)))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    d=lambda v:[x[0] for x in G[v]]
    say('D0',not any(z[2] for z in Z),'every function ran')
    say('D1',all(abs(a-b)<=2 for a,b in zip(d('as is')[2:6],(80,80,78,76))),'duty at 2800, 3000, 3200, 3400 rpm: %s; middle of the logs for the 200 rpm from there on: 80, 80, 78, 76'%d('as is')[2:6])
    say('D2',d('cap 80 to 100')[2:]==d('as is')[2:] or max(b-a for a,b in zip(d('as is'),d('cap 80 to 100')))<=8,'a higher cap alone: '+str(d('cap 80 to 100'))); say('D3',min(b-a for a,b in zip(d('as is')[2:],d('both')[2:]))>=5,'cap and max table together raise it: '+str(d('both')))
    say('D4',d('Initial Wastegate Duty +10 %')[2:]==d('as is')[2:],'a higher initial table changes nothing from 2800 rpm on: '+str(d('Initial Wastegate Duty +10 %')))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
