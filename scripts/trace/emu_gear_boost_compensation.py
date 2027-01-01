#!/usr/bin/env python3
"""Row 328: "Target Boost Compensation (1st Gear)" in copies of 20.19e in memory, full pedal with the turbo model of emu_boost_loop_whole_program.py (set from logs).
data = only the table and its speed limit (300 km/h); code = also the gear the code asks for, byte 0x013B37, 1 -> 2, so that 2nd gear gets it.  Nothing in rom/ is changed.  About 1 minute."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum,whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI,RISE,HOLD,at
ATM=14.4; SPEED={1:8.2,2:15.,3:19.6,4:26.5}; UP={2:1120.,3:550.}
def make(part,step,code):
    r=bytearray(M.ROMS['20.19e'])
    if part: r[0xC0C08:0xC0C14]=struct.pack('>3f',300.,part,step)
    if code: assert r[0x13B36:0x13B38]==b'\x88\x01'; r[0x13B37]=2
    return bytes(rom_checksum.fix(r))
def car(v,g,rpm):
    c=W.Car('20.19e',dict(rpm=2500.,pedal=1.15,map=500.,maf=1.75,speed=SPEED[g]*2.5),rom=make(*v),gear=g,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(20000); return c
def still(k):
    """boost held on its target: gear -> target psi, duty, factor, at 4500 rpm"""
    v,g=k; c=car(v,g,2500.)
    for _ in range(20): p=max(0.,c.f(0x5CA4)/PSI); c.state(dict(rpm=4500.,pedal=4.4,map=(p+ATM)*PSI,maf=volts('20.19e',.095*(p+ATM)*75),speed=SPEED[g]*4.5)); c.drive(100)
    return k,(round(c.f(0x5CA4)/PSI,1),round(c.f(0x5C98),1),round(c.f(0x5CF4),2)),dict(c.e.bad)
def pull(v):
    """2nd from 3500 to 6000 rpm, 0.3 s off the pedal, 3rd from 4400"""
    c=car(v,2,3000.); s=dict(p=0.,rpm=3000.,g=2,ped=4.4); duty=[75.]; L=[]; t0=c.t; go=[0]
    def f(_,t):
        if t%10: return
        duty.append(c.f(0x5C98)); duty[:]=duty[-8:]
        if s['g']==2 and s['rpm']>=6000 and not go[0]: go[0]=t
        if go[0] and t-go[0]<300: s['ped']=1.15; s['p']=max(0.,s['p']-.3)
        elif go[0] and s['g']==2: s.update(g=3,rpm=4400.,ped=4.4); c.e.set({0x6810:3,0x5FC0:3}); go.append(t)
        else:
            s['rpm']=min(6000.,s['rpm']+UP[s['g']]/100); goal=at(HOLD,s['rpm'])+.55*(duty[0]-60); s['p']+=max(-30.,min(at(RISE,s['rpm']),(goal-s['p'])/.35))/100
        c.state(dict(rpm=s['rpm'],pedal=s['ped'],map=(s['p']+ATM)*PSI,maf=volts('20.19e',min(430.,.095*(s['p']+ATM)*s['rpm']/60)),speed=SPEED[s['g']]*s['rpm']/1000))
        L.append((t-t0,s['g'],s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x8CE0),c.f(0x8558),s['ped'],c.f(0x5CF4)))
    c.drive(5200,f); a=[x for x in L if x[1]==2 and x[8]>2]; b=[x for x in L if x[1]==3]; z=b[0][0]; full=next((x[0]-z for x in b if x[9]>=.999),None)
    hit=next((x[0]-z for x in b if x[4]>12 and x[3]>=x[4]-.5),None)
    return v,(round(max(x[3] for x in a),1),round(a[-1][3],1),round(a[-1][4],1),round(a[-1][5],1),round(a[-1][6]),round(a[-1][7])),(full,hit,round(max(x[3]-x[4] for x in b if x[4]>12),1)),[q for _,q in c.said(t0) if q.startswith('P01') or q=='P0244'],dict(c.e.bad)
if __name__=='__main__':
    O=(0,1.,0); J=[((.6,1.,0),g) for g in(1,2,3,4)]+[((.8,1.,1),g) for g in(1,2,3)]; V=[O]+[(p,1.,1) for p in(.9,.88,.86,.84,.82,.8,.6)]+[(.88,.05,1)]
    with Pool(10) as p: q=p.map_async(still,J,1); R=p.map(pull,V,1); Q=q.get()
    ok=[]; S={k:x for k,x,_ in Q}; G={v:(a,b,c) for v,a,b,c,_ in R}
    print('factor, step, gear byte changed; gear | target psi, duty, factor at 4500 rpm'); [print('  ',*v,g,'|',*x) for (v,g),x in S.items()]
    print('factor (0 = as is), step per pass, code | 2nd: highest boost, at 6000 rpm: boost, target, duty, plate, request | 3rd: ms to factor 1, ms to boost on target, psi over target | codes'); [print('  ',*v,'|',*a,'|',*b,'|',c) for v,(a,b,c) in G.items()]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('G0',not any(x[-1] for x in Q+R),'every function ran')
    say('G1',S[(.6,1.,0),1][2]==.6 and all(S[(.6,1.,0),g][2]==1 for g in(2,3,4)),'the table acts in 1st gear only')
    say('G2',S[(.8,1.,1),2][2]==.8 and S[(.8,1.,1),1][2]==1 and S[(.8,1.,1),3][2]==1,'with the code byte 2 it acts in 2nd gear only')
    B={v[0] or 1:a for v,(a,_,_) in G.items() if v[1]==1}
    say('G3',B[.88][1]<B[1][1]-2.5 and all(B[f][3]==60 and B[f][1]>B[1][1] for f in(.8,.6)),'2nd gear at 6000 rpm, factor: boost, target, duty: %s; under a target of 12 psi the duty stays at its start value and boost is HIGHER than without the cut'%{f:a[1:4] for f,a in B.items()})
    say('G4',all(b[1]<700 and b[2]<1.2 for _,b,_ in G.values()) and not any(c for *_,c in G.values()),'into 3rd: on target within 0.7 s of the pedal, under 1.2 psi over it, no code')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
