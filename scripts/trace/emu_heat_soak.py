#!/usr/bin/env python3
"""Row 319: a restart with a hot intake sensor (heat-soaked), 20.19e and stock: part load and full pedal at intake air 25 to 90 C.  About 1 minute.  Logs: hot_intake_in_logs.py."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import HEALTHY_NET,PSI
ATM=14.4; AIR=(25.,40.,50.,60.,70.,80.,90.); QUIET={'P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138','P0230'}
def go(k):
    n,air=k
    def st(ped,r,l,p): return dict(rpm=r,pedal=ped,map=(p+ATM)*PSI,maf=volts(n,l*r/60),speed=19.6*r/1000)
    c=W.Car(n,st(1.15,2500.,.4,-7.),gear=3,force={**HEALTHY_NET,0x6354:90.,0x6364:air,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in HEALTHY_NET]; c.drive(48000); t0=c.t
    v=lambda:(round(c.f(0x7E90),1),round(14.7/c.f(0x7310),2),round(c.f(0x8558)),round(c.f(0x5CA4)/PSI,1),round(c.f(0x5C98)),round(c.f(0x8CE0)))
    a=v(); c.state(st(4.4,4000.,2.4,14.)); c.drive(4000); b=v(); c.state(st(4.4,5500.,2.6,17.)); c.drive(3000); d=v(); c.state(st(1.15,2500.,.4,-7.)); c.drive(3000)
    c.e.set({0x6364:30.}); c.drive(1000); return k,a,b,d,v(),sorted({x for t,x in c.said(t0)}-QUIET),dict(c.e.bad)
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(go,[(n,a) for n in('20.19e','20.19c','stock') for a in AIR],1)
    G={k:x for k,*x in Z}; ok=[]; print('rom, intake air C (F) | timing, AFR, request, target psi, duty, plate: cruise 2500 | full pedal 4000 | full pedal 5500 | cruise 1 s after the air is 30 C again | codes')
    for k,x in G.items(): print('  ',k[0],'%.0f (%.0f)'%(k[1],k[1]*1.8+32),'|',' | '.join(' '.join(map(str,y)) for y in x[:4]),'|',x[4])
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    e=lambda a,i,j:G['20.19e',a][i][j]
    say('A0',not any(z[-1] for z in Z),'every function ran')
    say('A1',e(80.,1,0)<e(25.,1,0)-3,'full pedal at 4000 rpm: timing '+str({a:e(a,1,0) for a in AIR}))
    say('A2',all(abs(e(a,1,1)-e(25.,1,1))<.05 for a in AIR),'command fuel at full pedal is the same')
    say('A3',e(80.,1,3)<=e(25.,1,3),'target at 4000 rpm: '+str({a:e(a,1,3) for a in AIR}))
    say('A4',all(abs(e(a,3,0)-e(25.,0,0))<.6 for a in AIR),'cooler air: the timing is back within 1 s')
    say('A5',all(G[n,a][4]==([] if n!='stock' else ['P0244']) for n,a in G),'no code from the air temperature.  Stock stores P0244 at every temperature because this test gives it 17 psi against a target of 13')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
