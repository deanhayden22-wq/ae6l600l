#!/usr/bin/env python3
"""Row 330: "Boost Limit (Fuel Cut)_" lowered and its wait 0x0CBC0D shortened in copies of 20.19e in memory: does the cut come before P0108 when the wastegate stays shut, and does it leave a normal pull alone?
Pull in 3rd from 3000 rpm with the turbo model of emu_boost_loop_whole_program.py.  While the injectors are off boost falls at a chosen speed (15, 30, 60 psi/s: not known for this car).  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import desc_types,emu_editor_limits as M,rom_checksum,whole_car as W
from emu_full_pedal_limits import cells
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI,RISE,HOLD,LIMIT,TURBOS,at
ATM=14.4
def make(lim,n):
    r=bytearray(M.ROMS['20.19e'])
    if lim: k,b=desc_types.scaling(r,0xADA24)[:2]; cells(r,'Boost Limit (Fuel Cut)_',lambda v:min(v,((lim+ATM)*PSI-b)/k)); r[0xCBC0D]=n
    return bytes(rom_checksum.fix(r))
def pull(k):
    """(limit psi of boost or 0 = as it is, wait count, wastegate stays shut, psi/s while cut, turbo)"""
    lim,n,fault,fall,(hold,slope,tau)=k; c=W.Car('20.19e',dict(rpm=3000.,pedal=1.15,map=500.,maf=1.75,speed=60.),gear=3,rom=make(lim,n),force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(15000)
    s=dict(p=0.,rpm=3000.); d=[75.]; L=[]; t0=c.t
    def f(_,t):
        if t%4: return
        if not t%12: d.append(c.f(0x5C98)); d[:]=d[-7:]; s['rpm']=min(6000.,s['rpm']+6.6)
        off=c.u16(0x7D80)==0xFFFF; goal=at(HOLD,s['rpm'])+hold+slope*(d[0]-60)+(99 if fault else 0)
        s['p']+=(-fall if off else max(-30.,min(at(RISE,s['rpm']),(goal-s['p'])/tau)))*.004; p=s['p']=max(0.,min(45.,s['p']))
        c.state(dict(rpm=s['rpm'],pedal=4.4,map=(p+ATM)*PSI,maf=volts('20.19e',min(430.,.095*(p+ATM)*s['rpm']/60)),speed=20*s['rpm']/1000)); L.append(((t-t0)/1000,s['rpm'],p,c.b(0x7CE8),off,c.f(0x5C98),c.b(0x9707)))
    c.drive(5500,f); cut=next((x for x in L if x[3]),None); n=sum(b[3]>a[3] for a,b in zip(L,L[1:])); cel=next((x for x in L if x[6]==1),None)
    return k,dict(top=round(max(x[2] for x in L),1),cut=cut and (round(cut[0],2),round(cut[1]),round(cut[2],1)),cuts=n,p0108=cel and round(cel[0],2),duty_end=round(L[-1][5]),boost_end=round(sum(x[2] for x in L[-250:])/250,1),codes=sorted({q for t,q in c.said(t0)}),bad=dict(c.e.bad))
if __name__=='__main__':
    T=TURBOS[0]; K=[(0,63,1,30,T)]+[(l,n,1,30,T) for l in(20.5,21,21.5) for n in(5,10,16,63)]+[(21,n,1,q,T) for n in(5,10,16) for q in(15,60)]+[(l,n,0,30,t) for l,n in((20.5,5),(21,5),(21,10)) for t in TURBOS]
    with Pool(8) as p: R=dict(p.map(pull,K,1))
    print('limit psi, wait x 32 ms, wastegate stuck shut, psi/s while cut, turbo | result (cut: s, rpm, boost; top: highest boost; end: last second)')
    for k,r in R.items(): print('  ',*k[:4],k[4],'|',', '.join(f'{a} {b}' for a,b in r.items() if a!='bad'))
    ok=[]; V=lambda **w:[r for k,r in R.items() if all(k[i]==w[n] for i,n in enumerate(('lim','n','fault','fall')) if n in w)]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    a=V(lim=0)[0]; five=V(n=5,fault=1); lost=V(n=16,fault=1)+V(n=63,fault=1,lim=21)
    say('C0',not any(r['bad'] for r in R.values()),'every function ran')
    say('C1',not a['cut'] and a['p0108'],'as it is: no cut, P0108 at %s s, boost goes on up'%a['p0108'])
    say('C2',all(r['cut'] and not r['p0108'] and r['top']<26 for r in five),'wait 5 (0.16 s): the cut comes first in all %d runs, highest boost %s'%(len(five),sorted(r['top'] for r in five)))
    say('C3',all(r['p0108'] for r in lost),'wait 16 (0.5 s) or 63: P0108 comes in all %d runs and boost is not held'%len(lost))
    n=V(fault=0); say('C4',not any(r['cut'] or r['codes'] for r in n),'%d normal pulls: no cut, no code, highest boost %s'%(len(n),max(r['top'] for r in n)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
