#!/usr/bin/env python3
"""Row 397: pieces of 12-9 log0005 (day 2) before and after the stop at Concord, fed to the whole program: which fuel pump step does it ask for, at 14.0 and 12.5 V, and what does the voltage do to fuel?
Also the step by load at 3350 rpm, and what a wrong dead time table would do at highway pulses.  Needs the raw log."""
import glob,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_replay as LR
from emu_knock_whole_program import volts
import whole_car as W
LOG='/home/dean/personal/ae6l600l/logs/12-9 20.19e/log0005.csv'; PARTS=12
def pieces():
    L=LR.load(LOG); t0=L[0]['time']; o={'before':[],'after':[]}; i=50
    while i<len(L)-130:
        r=L[i]; w=L[i:i+125]; m=(r['time']-t0)/60; i+=125
        if not(2<m<40 or 45<m<75) or any(not 3000<=x['RPM']<=3700 or x['FFB']>14.3 or not .85<=60*x['MAF']/x['RPM']<=1.25 for x in w): continue
        o['before' if m<42 else 'after'].append(i-125)
    return {k:v[::max(1,len(v)//PARTS)][:PARTS] for k,v in o.items()}
def run(k):
    part,i,v=k; L=LR.load(LOG,i,125); q={}
    for r in L: r['mrp']=r['MAP']-r['ATM(psi)']
    R=LR.Replay('20.19e',L[0],trims=True,force={0x4130:v}); R.cells=(lambda f:lambda r:({**f(r)[0],0x4130:v},f(r)[1]))(R.cells); n=0; s=[0.]*5
    for r in L:
        x=R.step(r); d=round(R.e.f(0x8354)); q[d]=q.get(d,0)+1; n+=1
        for j,a in enumerate((R.e.f(0x8360),x['IPW'],R.e.f(0x7D94)/1000,r['wbo2']/r['FFB'],x['load'])): s[j]+=a
    return k,q,[a/n for a in s],dict(R.e.bad)
def by_load(k):
    l,v=k; c=W.Car('20.19e',dict(rpm=3350.,speed=133.,pedal=2.2,map=max(300.,min(1500.,450+l*330)),maf=volts('20.19e',l*3350/60)),force={0x6354:0.,0x6350:80.,0x6364:12.,0x4130:v,0x971C:0,0x9704:0}); c.drive(40000); return k,c.f(0x8354),c.f(0x8360),c.f(0x7D84)/1000-c.f(0x7D94)/1000,c.f(0x7D94)/1000,c.f(0x7310),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    P=pieces(); LD=(.5,.7,.85,1.,1.15,1.3,1.6)
    with Pool(11) as p: Z=p.map(job,[(run,(a,i,v)) for a in P for i in P[a] for v in(14.,12.5)]+[(by_load,(l,v)) for l in LD for v in(14.,12.5)],1)
    R=[z for f,z in Z if f=='run']; B={z[0]:z[1:] for f,z in Z if f=='by_load'}; print('pieces of 5 s: before %d, after %d'%(len(P['before']),len(P['after'])))
    print('part, volts | rows at each pump duty % | flow l/h, injector time ms, without dead time, wideband / command, ECU load'); T={}
    for a in P:
        for v in(14.,12.5):
            q={}; s=[z[2] for z in R if z[0][0]==a and z[0][2]==v]
            for z in R:
                if z[0][0]==a and z[0][2]==v:
                    for d,n in z[1].items(): q[d]=q.get(d,0)+n
            T[a,v]=q,[sum(x)/len(s) for x in zip(*s)]; print('  %-6s %.1f | %s | '%(a,v,dict(sorted(q.items()))),' '.join('%.3f'%x for x in T[a,v][1]))
    print('steady 3350 rpm: load | 14.0 V: duty, l/h, dead time ms, fuel ms, command | 12.5 V'); [print('  %.2f |'%l,' | '.join('%3.0f %5.1f %.2f %.3f %.3f'%B[l,v][:5] for v in(14.,12.5))) for l in LD]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('C0',not any(z[3] for z in R) and not any(b[-1] for b in B.values()),'every function ran')
    top=lambda a:max(T[a,14.][0],key=T[a,14.][0].get); say('C1',top('before')==top('after'),'the same pump step before and after: mostly %d %%'%top('before'))
    say('C2',all(T[a,14.][0]==T[a,12.5][0] for a in P),'the step does not depend on voltage'); d=max(abs(B[l,14.][3]/B[l,12.5][3]-1) for l in LD); e=B[1.,12.5][2]-B[1.,14.][2]
    say('C3',d<.001,'1.5 V less: fuel part of the pulse the same, %.2f ms more dead time'%e); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
