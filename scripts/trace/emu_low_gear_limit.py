#!/usr/bin/env python3
"""Row 317: "Requested Torque Limit A" and B rows 1 and 2 (1st and 2nd gear) at 250 or 300 in copies of 20.19e in memory; the change from 2nd into 3rd.  Nothing in rom/ is changed.  About 1 minute."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,rom_checksum,whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI
D=defs.load(); ATM=14.4; QUIET={'P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138','P0230'}; SPEED={2:15.,3:19.6}
def make(v):
    r=bytearray(M.ROMS['20.19e'])
    if v: 
        for q in('A','B'):
            t=D.get(f'Requested Torque Limit {q} (Per Gear/Engine Speed)'); nx=t.shape[1]; w=t.byte_length//t.n_cells;
            full=int.from_bytes(r[t.address:t.address+w],'big'); r[t.address:t.address+2*nx*w]=round(full*v/500).to_bytes(w,'big')*(2*nx)          # cells hold 500 today
    return bytes(rom_checksum.fix(r))
OUT=(('request',0x8558,1),('plate',0x8CE0,1),('target psi',0x5CA4,PSI),('duty',0x5C98,1),('timing',0x7E90,1),('AFR',0x7310,0))
val=lambda c:tuple(round(14.7/c.f(a) if not m else c.f(a)/m,1) for _,a,m in OUT)
def go(k):
    v,hot=k; o={}; s={'p':0.}
    def st(ped,r,g): return dict(rpm=r,pedal=ped,map=(s['p']+ATM)*PSI,maf=volts('20.19e',min(430.,.095*(s['p']+ATM)*r/60)),speed=SPEED[g]*r/1000)
    c=W.Car('20.19e',st(1.15,2500.,2),rom=make(v),gear=2,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(48000); t0=c.t
    for r in(3000.,4000.,5000.,6000.,6300.):
        for _ in range(16): s['p']=max(-3.,c.f(0x5CA4)/PSI); c.state(st(4.4,r,2)); c.drive(100)
        o[r]=val(c)
    L=[]; c.state(st(1.15,5200.,2)); s['p']=5.; c.drive(300); c.e.set({0x6810:3,0x5FC0:3}); a=c.t
    def f(_,t):
        if t%10==0: s['p']+=max(-.3,min(.25,c.f(0x5CA4)/PSI-s['p'])); c.state(st(4.4,4600.+2.*(t-a)/10,3)); L.append((t-a,*val(c)))
    c.drive(1500,f); s['p']=18.; same=val(c)
    # the other way: full pedal in 3rd held, gear byte falls to 2 (slipping or a wrong gear read)
    c.e.set({0x6810:2,0x5FC0:2}); q=[]
    for i in range(40): c.drive(10); q.append((10*(i+1),*val(c)))
    return k,o,L,same,q,sorted({x for t,x in c.said(t0)}-QUIET),dict(c.e.bad)
if __name__=='__main__':
    K=[(v,0) for v in(0,300,250,200)]
    with Pool(4) as p: Z=p.map(go,K,1)
    ok=[]; G={k[0]:z for (k,*z) in Z}; print('limit in 1st and 2nd (0 = as is), rpm |',', '.join(n for n,*_ in OUT))
    for v,(o,L,same,q,s,b) in G.items():
        for r,x in o.items(): print('  ',v,'%d'%r,'|',*x)
        print('     into 3rd, ms after the pedal is down:',*[x for x in L if x[0] in(10,50,100,200,400,1000)]); print('     3rd to 2nd at full pedal, ms:',*[x for x in q if x[0] in(10,20,50,100,200,400)],'codes',s)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('B0',not any(z[-1] for z in Z),'every function ran')
    say('B1',all(abs(G[v][0][4000.][0]-v)<2 for v in(300,250,200)),'the request follows the limit: '+str({v:G[v][0][4000.][0] for v in(300,250,200)}))
    say('B2',all(G[v][1][-1][1]>355 for v in G),'in 3rd the request is the full one again')
    say('B3',not any(z[-2] for z in Z),'no codes')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
