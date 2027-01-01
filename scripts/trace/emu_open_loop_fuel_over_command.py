#!/usr/bin/env python3
"""Row 334: warm steady open loop in the whole program: what fuel it gives for a known airflow, against the command.  Is any enrichment left that the logged command (FFB) does not show?
Points: rpm, airflow g/s, pressure psi over atmosphere.  Trims 0.  'Engine Load Compensation' as it is and set to 0 in a copy in memory."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_replay as R,emu_editor_limits as M,rom_checksum,defs,desc_types
from emu_injector_time_per_cylinder import table
DEAD=.806
def rom(n,zero):
    r=bytearray(M.ROMS[n])
    if zero:
        for a in(0xC3C3C,0xC3D3C): r[a:a+154]=bytes([128])*154
    return bytes(rom_checksum.fix(r))
def run(k):
    n,z,rpm,maf,psi,iat=k; row={'time':0,'RPM':rpm,'MAF':maf,'mrp':psi,'ATM(psi)':14.4,'MPH':60,'Accelerator':45.,'Throttle':40.,'ECT':190.,'IAT':iat,'AFC':0.,'AFL':0.}
    c=R.Replay(n,row,rom=rom(n,z),trims=True)
    for _ in range(50): o=c.step(row)
    t=o['IPW']-DEAD; load=60*maf/rpm; phi=t/(1+table('A',t,rpm)/100)/(4.916*load); return k,o['FFB'],o['load']/load,100*(phi/(14.7/o['FFB'])-1)
if __name__=='__main__':
    P=((2700,50,-1.,70),(3000,55,-1.,70),(3450,60,-2.,70),(3600,62,-3.,70),(3450,60,-2.,40),(3450,60,-2.,110),(3000,70,2.,70),(3600,95,3.,70),(3300,100,6.,70),(4500,150,9.,70))
    K=[('20.19e',z,*p) for z in(0,1) for p in P]+[('20.19c',0,*p) for p in P[:3]]
    with Pool(10) as p: Z=p.map(run,K,1)
    print('rom, load compensation set to 0, rpm, g/s, psi, intake F | commanded AFR | load over airflow per turn | fuel over the command, %')
    for k,a,l,f in Z: print('  ',*k,'| %.2f | %.3f | %+.1f'%(a,l,f))
    ok=[]; G={k:(l,f) for k,a,l,f in Z}
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('O1',all(abs(f)<.6 for k,(l,f) in G.items() if k[1]),"with 'Engine Load Compensation' at 0 the fuel is the command within 0.6 % at every point: no other hidden enrichment")
    say('O2',all(abs(f-100*(l-1))<.6 for k,(l,f) in G.items() if not k[1]),'as it is the fuel is over the command by exactly what that table adds to the load')
    say('O3',G['20.19e',0,3450,60,-2.,70][1]>5 and abs(G['20.19e',0,3300,100,6.,70][1])<.5,'6 % at 3450 rpm and -2 psi, nothing from 6 psi up')
    say('O4',len({round(G['20.19e',0,3450,60,-2.,i][1],1) for i in(40,70,110)})==1,'intake air temperature changes nothing')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
