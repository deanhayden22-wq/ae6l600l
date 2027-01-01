#!/usr/bin/env python3
"""Row 405: what the program itself does when the defrost (air conditioning request) is switched on in 5th gear cruise: the same engine point with request off and on, then with the extra load a compressor makes, and with a lower battery voltage.  20.19e and stock, whole program.
Runs 40 s first: the fuel after a start is still falling until then."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
CELL={'compressor':('b',0x5BE2),'fan 1':('b',0x8E0A),'fan 2':('b',0x8E0B),'closed loop':('b',0x7448),'timing':('f',0x7E90),'AFR command':('f',0x7310),'pulse us':('f',0x7D94),'with dead time':('f',0x7D84),'pump %':('f',0x8354),'plate':('f',0x8CE0),'cam':('f',0x9244),'torque':('f',0x8558),'boost target':('f',0x5CA4),'duty':('f',0x5C98)}
PT={'cruise, load 0.72':(3100.,.72),'3100 rpm, load 1.0':(3100.,1.),'3350 rpm, load 1.2':(3350.,1.2)}
CASE={'off':(0,0.,None),'on':(1,0.,None),'on, load +0.05':(1,.05,None),'on, battery 13.6 V':(1,0.,13.6)}
def run(k):
    n,pt,cs=k; r,l=PT[pt]; ac,dl,v=CASE[cs]; l+=dl; st=dict(rpm=r,pedal=1.55,speed=r/24.6,map=100+l*640,maf=volts(n,l*r/60)); f={0x6354:0.,0x6350:88.,0x6364:15.,0x971C:0,0x9704:0,0x65C4:ac}
    f[0x4130]=v or 14.1
    c=W.Car(n,st,gear=5,force=f); [c.e.put(a,1,0) for a in(0x971C,0x9704)]; c.drive(40000); o={q:(c.b(a) if t=='b' else c.f(a)) for q,(t,a) in CELL.items()}; o['AFR command']=14.7/o['AFR command']
    # the moment of switching: off -> on
    return k,o,dict(c.e.bad)
def switch(n):
    r,l=3100.,1.; c=W.Car(n,dict(rpm=r,pedal=1.55,speed=r/24.6,map=100+l*640,maf=volts(n,l*r/60)),gear=5,force={0x6354:0.,0x6350:88.,0x6364:15.,0x971C:0,0x9704:0,0x65C4:0,0x4130:14.1}); c.drive(40000); a=[c.f(x) for x in(0x7E90,0x7310,0x8CE0,0x7D94)]; lo=a[:]; hi=a[:]; t0=c.t; on=[None]
    def f(cc,t):
        if on[0] is None and cc.b(0x5BE2): on[0]=t-t0
        for i,x in enumerate((0x7E90,0x7310,0x8CE0,0x7D94)): q=cc.f(x); lo[i]=min(lo[i],q); hi[i]=max(hi[i],q)
    c.e.set({0x65C4:1}); c.drive(5000,f); return n,on[0],a,lo,hi
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    N=('20.19e','stock')
    with Pool(11) as p: Z=p.map(job,[(run,(n,q,s)) for n in N for q in PT for s in CASE]+[(switch,n) for n in N],1)
    R={z[0]:z[1:] for f,z in Z if f=='run'}; print('tune, point, air conditioning |',', '.join(CELL))
    for k,v in R.items(): print('  ',*k,'|',' '.join('%d'%v[0][q] if t=='b' else '%.2f'%v[0][q] for q,(t,_) in CELL.items()))
    for f,z in Z:
        if f=='switch': print('switched on at 3100 rpm, load 1.0,',z[0],'| compressor output after',z[1],'ms | before, least, most in 5 s: timing %.2f %.2f %.2f, fuel factor %.3f %.3f %.3f, plate %.2f %.2f %.2f, pulse %.0f %.0f %.0f'%tuple(x for i in range(4) for x in(z[2][i],z[3][i],z[4][i])))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    e=lambda q,s,c:R['20.19e',q,s][0][c]; say('A0',not any(v[-1] for v in R.values()),'every function ran'); say('A1',all(e(q,'off','compressor')==0 and e(q,'on','compressor')==1 for q in PT),'the request reaches the compressor output')
    say('A2',all(abs(e(q,'on',c)-e(q,'off',c))<t for q in PT for c,t in(('AFR command',.01),('timing',.05),('pulse us',3.),('cam',.05),('pump %',.1))),'same mixture command, timing, pulse, cam and pump duty with the request on')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
