#!/usr/bin/env python3
"""Row 329: a pull in 3rd from 2400 rpm with the 80 % cap as it is, with the cap at 90, and with the cap and the "Max Wastegate Duty_" rows up to 3600 rpm at 90, in copies of 20.19e and 20.19c in memory.
Turbo model of emu_boost_loop_whole_program.py, set from logs at about 80 %; gain = how much faster it comes per 10 % more duty (0: the valve is already shut at 80 %).  Nothing in rom/ is changed.  About 1 minute."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,rom_checksum,whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI,RISE,HOLD,LIMIT,at
D=defs.load(); ATM=14.4
def make(n,cap,low):
    r=bytearray(M.ROMS[n])
    if cap: r[0x14004:0x14008]=struct.pack('>f',cap)
    if low:
        t=D.get('Max Wastegate Duty_'); Y=t.y_axis.read(r); V=t.read(r); nx=len(V[0]); w=t.byte_length//t.n_cells; k=max(range(t.n_cells),key=lambda q:V[q//nx][q%nx]); one=int.from_bytes(r[t.address+k*w:t.address+k*w+w],'big')/V[k//nx][k%nx]      # raw counts per %
        for j,y in enumerate(Y):
            if y<=3600:
                for i in range(nx): a=t.address+(j*nx+i)*w; r[a:a+w]=round(max(V[j][i],low)*one).to_bytes(w,'big')
    return bytes(rom_checksum.fix(r))
def pull(k):
    n,cap,low,gain,fault=k; c=W.Car(n,dict(rpm=2400.,pedal=1.15,map=500.,maf=1.75,speed=47.),gear=3,rom=make(n,cap,low),force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(20000)
    s=dict(p=0.,rpm=2400.); d=[75.]; L=[]; t0=c.t
    def f(_,t):
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(4800.,s['rpm']+5.); goal=at(HOLD,s['rpm'])+.55*(d[0]-60)+(99 if fault else 0)
        s['p']+=max(-30.,min(at(RISE,s['rpm'])*(1+gain*max(0.,d[0]-80)/10),(goal-s['p'])/.35))/100; p=s['p']
        c.state(dict(rpm=s['rpm'],pedal=4.4,map=(p+ATM)*PSI,maf=volts(n,min(430.,.095*(p+ATM)*s['rpm']/60)),speed=19.6*s['rpm']/1000)); L.append(((t-t0)/1000,s['rpm'],p,c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x5CC4),c.f(0x5CAC),c.f(0x5CB0)))
    c.drive(6000,f); w=lambda r:next(x for x in L if x[1]>=r); hit=next((x for x in L if x[3]>12 and x[2]>=x[3]-.5),None); z=next((x for x in L if x[2]>5 and x[4]<5),None)
    return k,[round(w(r)[4]) for r in(2600,2800,3000,3200,3400,3600,4000)],[round(w(r)[2],1) for r in(3000,3400)],hit and (round(hit[0],2),round(hit[1])),round(max(x[2] for x in L),1),round(max(x[2]-x[3] for x in L if x[3]>12),1),round(max(abs(x[7]) for x in L),1),round(sum(x[2]+ATM>LIMIT for x in L)/100,2),z and round(z[2],1),[(t,q) for t,q in c.said(t0) if q[:4] in('P010','P024')],[(round(w(r)[5]),round(w(r)[6],1)) for r in(2600,3000,3200,3400,3600)],dict(c.e.bad)
if __name__=='__main__':
    K=[('20.19e',*v,g,0) for v in((0,0),(90.,0),(90.,90.)) for g in((0,.15,.3) if v[1] else (0,))]+[('20.19c',*v,.15,0) for v in((0,0),(90.,90.))]+[('20.19e',90.,90.,0,1)]
    with Pool(8) as p: Z=p.map(pull,K,1)
    G={z[0]:z[1:] for z in Z}; ok=[]
    print('rom, cap (0 as is), max table up to 3600 rpm, faster per 10 %, stuck | duty at 2600 2800 3000 3200 3400 3600 4000 rpm | boost at 3000, 3400 | on target s, rpm | highest boost, over target | I | s over P0108 limit | boost where duty went to 0 | codes, ms after the pedal | limit [5CC4], P [5CAC] at 2600 3000 3200 3400 3600')
    for k,v in G.items(): print('  ',*k,'|',*v[0],'|',*v[1],'|',*(v[2] or ('never',)),'|',*v[3:5],'|',v[5],'|',v[6],'|',v[7],'|',v[8],'|',*v[9])
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    E='20.19e'; a,b,c=G[E,0,0,0,0],G[E,90.,0,0,0],G[E,90.,90.,0,0]
    say('W0',not any(z[-1] for z in Z),'every function ran')
    say('W1',max(a[0])<=80 and all(y-x<=1 for x,y in zip(a[0][3:],b[0][3:])) and max(b[0][:3])>82,'the cap alone changes duty only up to about 3200 rpm: %s to %s'%(a[0],b[0]))
    say('W2',min(c[0][:2])>=89 and c[0][4]<86,'cap and "Max Wastegate Duty_" together: 90 only up to 2800 rpm, above that initial duty + P + I is less: %s'%c[0])
    say('W3',not any(G[k][8] for k in G if k[0]==E and not k[4]) and all(G[k][6]==0 for k in G if k[0]==E and not k[4]),'20.19e: no code and never over the P0108 limit')
    f=G[E,90.,90.,0,1]; say('W4',any(q=='P0108' for _,q in f[8]),'a wastegate that stays shut: %s, highest boost %.1f psi'%(f[8],f[3]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
