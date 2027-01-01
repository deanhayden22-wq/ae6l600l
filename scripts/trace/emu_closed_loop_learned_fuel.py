#!/usr/bin/env python3
"""Row 355: 300 s of logged highway (the three pieces of item 491) driven in the whole program with the engine model of item 474: what does the learned fuel cell over the last airflow limit hold at the end, and what does full pedal get from it?
  as is | edge = open loop from load 1.06 (item 494) | edge + 50 = the same with the last limit of "A/F Learning #1 Airflow Ranges" at 50 g/s
The engine needs the share NEED of the fuel the ECU gives without trims, by airflow: the calm points of the logs (airflow_curve_in_logs.py), closed and open loop, both tunes.  'twice' = the same errors doubled."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_open_loop_edge_moved as O,rom_checksum,log_replay as LR
from emu_fuel_learning_maf import Fuel,W
M=O.M
def top(r,v): r=bytearray(r); struct.pack_into('>f',r,0xCC07C,v); return bytes(rom_checksum.fix(r))
M.ROMS['as is']=M.ROMS['20.19e']; M.ROMS['edge']=O.rom(1); M.ROMS['edge + 50']=top(M.ROMS['edge'],50.); M.ROMS['only 50']=top(M.ROMS['20.19e'],50.)
W.M.ROMS.update(M.ROMS); N=('as is','only 50','edge','edge + 50')
NEED=((0,0.),(6,-2.5),(8,2.),(12,3.),(15,-1.),(20,-2.),(27,-1.7),(33,-2.7),(37,-.7),(42,-2.4),(47,-.5),(51,.4),(57,.7),(68,-3.),(74,-5.8),(77,-1.9),(90,-.3),(110,-5.7),(139,-3.2),(170,1.),(999,1.))
def need(g): i=max(j for j in range(len(NEED)-1) if NEED[j][0]<=g); (a,x),(b,y)=NEED[i:i+2]; return x+(y-x)*(g-a)/(b-a)
class Road(Fuel):
    f_=1.
    def exhaust(s):
        g=s.true*s.rpm/60; a,b=s.trims(); s.pipe.append((1+s.f_*need(g)/100)/(1+(a+b)/100)/s.f(0x7310) if s.f(0x7D94)>200 and s.f(0x7310)>0 and a>-90 else 1.3)
        while len(s.pipe)>60+1500/g: s.out=s.pipe.popleft(); s.lam+=(s.out-s.lam)/60
        s.hold(0x653C,4,__import__('struct').unpack('>I',struct.pack('>f',max(.7,min(2.,s.lam))))[0])
def rows():
    o=[]
    for _,f,i in O.pieces():
        R=LR.load(f,i,2500); q=[(r['RPM'],60*r['MAF']/r['RPM']) for r in R]
        for j in range(0,len(q),5): v=q[max(0,j-5):j+10]; o.append((R[j]['time']-R[0]['time'],sum(a for a,_ in v)/len(v),sum(b for _,b in v)/len(v)))
    return o
def drive(k):
    n,Q,fac=k; c=Road(n,3000,.5); c.f_=fac; c.run(16000); o=[]; cl=hi=0
    for i,(t,r,l) in enumerate(Q):
        c.go(r,l); c.run(200); cl+=c.b(0x7448)*.2; hi+=(l*r/60>40 and c.b(0x7448))*.2
        if i%250==249: o.append(c.learned())
    c.go(2400,.45); c.run(1500); c.go(4800,2.4); c.run(3000); return n,o,round(cl),round(hi),round(100*c.f(0x7878),1),round(c.f(0x7D94)/1000,2),fac,dict(c.e.bad)
if __name__=='__main__':
    Q=rows(); print(len(Q)*.2,'s of highway; over 40 g/s %.0f %% of it, over 50 %.0f %%, over 60 %.0f %%'%tuple(100*sum(l*r/60>g for _,r,l in Q)/len(Q) for g in(40,50,60)))
    with Pool(8) as p: Z=p.map(drive,[(n,Q,f) for n,f in [(n,1) for n in N]+[(n,2) for n in('as is','edge')]],1)
    print('copy, errors x | seconds in closed loop, of that over 40 g/s | the four learned cells %, every 50 s | full pedal after it: AFL applied %, pulse ms')
    for z in Z: print('   %-10s x%d | %d %d |'%(z[0],z[6],z[2],z[3]),*z[1],'| %+.1f %.2f'%z[4:6],z[7] or '')
    R={(z[0],z[6]):z for z in Z}; ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    last=lambda n,f=1:R[n,f][1][-1][3]
    say('V0',not any(z[7] for z in Z),'every function ran')
    say('V1',R['edge',1][3]>2.5*R['as is',1][3],'with the edge at load 1.06 closed loop over 40 g/s lasts %d s in place of %d'%(R['edge',1][3],R['as is',1][3]))
    say('V2',R['edge',1][1][0][3]<-.7 and R['as is',1][1][0][3]>-.3 and abs(last('edge')-last('as is'))<.5,'the cell gets there sooner (after 50 s %.1f against %.1f %%), not deeper (at the end %.1f against %.1f)'%(R['edge',1][1][0][3],R['as is',1][1][0][3],last('edge'),last('as is')))
    say('V3',-2.<R['edge',1][4]<-1. and -3.<R['edge',2][4]<-1.7,'full pedal then gets %.1f %% less fuel; with errors twice as large %.1f'%(R['edge',1][4],R['edge',2][4]))
    say('V4',abs(R['edge + 50',1][4])<.3 and abs(R['only 50',1][4])<.3,'with the limit at 50 g/s full pedal gets %.1f %%'%R['edge + 50',1][4])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
