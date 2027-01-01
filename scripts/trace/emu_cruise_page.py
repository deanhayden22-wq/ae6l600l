#!/usr/bin/env python3
"""Row 388: statements of docs/cruise-tables.md in the whole program of 20.19e and stock.
G  steady driving at many rpm / pedal / airflow points: does byte [90BE] (1 = cruise maps) follow the stated gates (torque request under the rpm curve, airflow under 45 g/s, 2 s)?
E  the same points with the decision held at cruise and at non-cruise, coolant 20 to 90 C: which outputs differ?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','analysis')]
import whole_car as W,cruise_gate_replay as Q
from emu_knock_whole_program import volts
OUT={'timing':0x7E90,'mixture':0x7310,'closed loop target':0x77C8,'cam':0x9244,'throttle':0x8CE0,'boost target':0x5CA4,'pulse':0x7D94,'cold-start retard':0x7FBC,'air for it':0x8AFC,'cold-engine retard [8000]':0x8000}
def st(n,rpm,ped,g): return dict(rpm=float(rpm),pedal=ped,map=250+60*g/rpm*330,maf=volts(n,g),speed=rpm/30.)
def gate(k):
    n,rpm,ped,g=k; c=W.Car(n,st(n,rpm,ped,g),gear=4,force={0x6354:0.,0x6350:88.,0x971C:0,0x9704:0}); c.drive(9000); return k,c.b(0x90BE),c.f(0x85E4),c.f(0x63C4),c.f(0x90A8),dict(c.e.bad)
def hold(k):
    n,t,rpm,g,cr=k; c=W.Car(n,st(n,rpm,1.6,g),gear=4,force={0x6354:0.,0x6350:float(t),0x90BE:cr,0x90A8:1.-cr,0x971C:0,0x9704:0}); c.drive(7000); return k,{q:c.f(a) for q,a in OUT.items()},dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    K=[('20.19e',r,p,g) for r in(1600,2200,2600,2900,3100,3300,3700) for p,g in((1.25,8.),(1.4,20.),(1.7,40.),(1.25,52.),(2.0,60.))]; PT=[(1800,10.),(2400,20.),(2900,30.)]; TT=(20,40,60,90)
    with Pool(11) as p: Z=p.map(job,[(gate,k) for k in K]+[(hold,(n,t,*q,c)) for n in('20.19e','stock') for t in TT for q in PT for c in(0,1)],1)
    G={z[0]:z[1:] for n,z in Z if n=='gate'}; E={z[0]:z[1:] for n,z in Z if n=='hold'}; bad=[]; on=0
    print('rpm | torque request, airflow, [90BE], stated limit to enter, to leave (between: as before)'); 
    for k in K:
        b,t,g,w,_=G[k]; lim,ex=Q.lut(Q.SET,k[1]),Q.lut(Q.CLEAR,k[1]); may={1} if t<lim and g<45 else {0} if t>=ex or g>=50 else {0,1}; on+=b; bad+=[k]*(b not in may); print('   %d | %5.0f %5.1f %d  %4.0f %4.0f%s'%(k[1],t,g,b,lim,ex,'' if b in may else '   NOT AS STATED'))
    D={}
    for n in('20.19e','stock'):
        for t in TT: D[n,t]={q:max(abs(E[n,t,*p,0][0][q]-E[n,t,*p,1][0][q]) for p in PT) for q in OUT}; print('   %-6s coolant %d C, largest difference cruise against non-cruise: '%(n,t)+(', '.join('%s %.3g'%x for x in D[n,t].items() if x[1]>1e-3) or 'none'))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('Z0',not any(x[-1] for x in G.values()) and not any(x[-1] for x in E.values()),'every function ran'); say('Z1',not bad and 0<on<len(K),'the decision is as stated at all %d points, cruise at %d'%(len(K),on))
    say('Z2',all(v<1e-3 for v in D['20.19e',90].values()),'20.19e, warm: cruise or not makes no difference to any output'); say('Z3',max(D['stock',90].values())>.3,'stock, warm: it does')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
