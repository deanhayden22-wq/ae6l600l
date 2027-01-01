#!/usr/bin/env python3
"""Row 308: throttle stabs at part load from the 20.19c/e logs, replayed through the whole program: which fuel term covers them.  About 2 minutes."""
import os,sys,statistics as st
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import throttle_stabs_in_logs as TS,log_replay as LR
KEY=('time','RPM','ped','thr','MAF')
def one(k):
    name,rows,at=k; o=[]; R=None; tip=[]; last=[0]
    for r,x,R in LR.replay(name,rows,trims=True):
        e=R.e
        if not hasattr(e,'plain_run'):
            e.plain_run=e.run
            def run(*a,_e=e,**kw):
                q=_e.plain_run(*a,**kw); n=_e.b(0x7C5C)
                if n>last[0]: tip.append((r['time']-at,_e.f(0x7C3C)/1000))
                last[0]=n; return q
            e.run=run
        o.append((round(r['time']-at,2),r['FFB'],x['FFB'],r['IPW'],x['IPW'],r['wbo2'],e.f(0x73B4),e.f(0x798C),e.b(0x6254),x['load']))
    return o,tip,dict(R.e.bad)
def rows(k):
    f,i,R=k; name='20.19c' if '20.19c' in f else '20.19e'; at=R[i]['t']; a=[r for r in LR.load(f) if -3<r['time']-at<2.2]
    for r in a: r.setdefault('load',60*r['MAF']/max(1,r['RPM'])); r.setdefault('mrp',r['MAP']-r['ATM(psi)'])
    return name,a,at
if __name__=='__main__':
    E=TS.E; J=[rows(k) for k in E]; q=lambda v:[round(x,2) for x in st.quantiles(v,n=4)]
    with Pool(10) as p: Z=p.map(one,J,1)
    say_=[]; print(len(E),'stabs from the logs replayed.  For each: highest load-change term [73B4], richest command log / program, tip-in pulses and their sum in ms, pulse before the stab ms, leanest wideband 0.2 to 1.2 s after')
    T=[];D=[];N=[];S_=[];B=[];L_=[]
    for (f,i,R),(o,tip,bad) in zip(E,Z):
        w=[x for x in o if -.1<=x[0]<1.2]; u=[x for x in o if 0<=x[0]<1.2]; T.append(max(x[6] for x in w)); lo=min(x[1] for x in w); pr=min(x[2] for x in w); n=[x for x in tip if -.1<=x[0]<1.2]; N.append(len(n)); S_.append(sum(x[1] for x in n)); D+=[x[2]-x[1] for x in w]
        B.append(R[i]['ipw']); L_.append(max(x[5] for x in o if .2<=x[0]<=1.2)); print('  ',f.split('/')[-2],f[-6:-4],'%.2f'%R[i]['t'],'rpm %.0f'%R[i]['rpm'],'load %.2f to %.2f'%(R[i]['load'],max(x[9] for x in w)),'| %.2f | %.2f %.2f | %d %.2f | %.2f | %.2f'%(T[-1],lo,pr,len(n),S_[-1],B[-1],L_[-1]))
    print('quarters: term',q(T),'| program minus log command',q(D),'| tip-in pulses',q(N),'sum ms',q(S_),'| pulse before',q(B),'| leanest wideband',q(L_))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('S0',not any(z[2] for z in Z),'every function ran')
    say('S1',abs(st.median(D))<.05 and q(D)[2]-q(D)[0]<.5,'commanded mixture: program and log agree in the middle within 0.05 AFR')
    say('S2',sum(x>.03 for x in T)>.8*len(T),'the load-change term [73B4] acts in %d of %d stabs'%(sum(x>.03 for x in T),len(T)))
    say('S3',sum(n>0 for n in N)>.5*len(N),'the separate tip-in pulses come in %d of %d'%(sum(n>0 for n in N),len(N)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
