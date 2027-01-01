#!/usr/bin/env python3
"""Row 347: what the smoother airflow curve of item 527 moves besides fuel.  Raw logs (not in the repo) replayed in the whole program twice: with the logged airflow, and with the airflow the fitted curve gives for the same sensor voltage.
Pieces: three of 100 s on the highway with the most changes to open loop (item 494) and the twelve of 16 s with the most time between 57 and 168 g/s."""
import glob,os,sys
from bisect import bisect_right
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_replay as LR, airflow_curve_in_logs as A, emu_airflow_curve as C, emu_open_loop_edge_moved as O
X,Y=A.curve(); N=[next((g for v,g in C.NEW.items() if abs(x-v)<.0015),y) for x,y in zip(X,Y)]
def new(g):
    i=min(len(Y)-2,max(0,bisect_right(Y,g)-1)); p=(g-Y[i])/((Y[i+1]-Y[i]) or 1); return N[i]+(N[i+1]-N[i])*p
def pulls():
    P=[]
    for f in sorted(glob.glob(O.L+'*20.19e*/log0*.csv')+glob.glob(O.L+'*20.19c*/log0*.csv')):
        R=LR.load(f); i=0
        while i+400<len(R):
            w=R[i:i+400]; t=w[-1]['time']-w[0]['time']; n=sum(57<x['MAF']<168 for x in w)
            if 15<t<18 and min(x['ECT'] for x in w)>170 and min(x['RPM'] for x in w)>900 and n>120: P.append((n,f,i)); i+=400
            else: i+=100
    P.sort(reverse=True); return P[:12]
def rows(f,i,n):
    o=[]
    for r in LR.load(f,i,n):
        r['mrp']=r['MAP']-r['ATM(psi)']; r.setdefault('load',60*r['MAF']/max(1,r['RPM'])); o.append(r)
    return o
def one(k):
    fit,f,i,n=k; D=rows(f,i,n)
    if fit:
        for r in D: r['MAF']=new(r['MAF'])
    o=[]
    for r,x,R in LR.replay('20.19e' if '20.19e' in f else '20.19c',D,trims=True):
        e=R.e; o.append((r['time'],r['RPM'],r['MAF'],e.f(0x63F8),x['IPW'],x['Timing'],e.f(0x9244),x['Trgt_Boost'],x['wgdc'],x['RQTQ'],e.f(0x798C)>0,e.b(0x8298),e.b(0x824A)))
    return k,o,dict(R.e.bad)
if __name__=='__main__':
    print('curve: volts, 20.19e, fitted: '+', '.join('%.2f %.1f %.1f'%(x,y,n) for x,y,n in zip(X,Y,N) if y!=n))
    P=[(f,i,2500) for _,f,i in O.pieces()]; Q=[(f,i,400) for _,f,i in pulls()]
    with Pool(9) as p: Z={k:(o,b) for k,o,b in p.map(one,[(fit,*q) for q in P+Q for fit in(0,1)],1)}
    print('fitted minus as is | log, s, rpm, highest load | airflow % mean | fuel % mean | timing: mean, lowest, highest | cam target lowest, highest | boost target, duty, torque: largest change | open loop share as is, fitted; changes to it | rows in another knock cell % | rows with FBKC allowed or not changed %')
    W=[]
    for q in P+Q:
        a,b=Z[0,*q][0],Z[1,*q][0]; n=len(a); d=lambda j:[y[j]-x[j] for x,y in zip(a,b)]; s=lambda v:sum(v)/len(v); hop=lambda o:sum(y[10] and not x[10] for x,y in zip(o,o[1:])); use=[(x,y) for x,y in zip(a,b) if x[4]>1.2 and y[4]>1.2]
        w=dict(t=d(5),c=d(6),bt=max(map(abs,d(7))),du=max(map(abs,d(8))),tq=max(map(abs,d(9))),air=100*(sum(y[2] for y in b)/sum(x[2] for x in a)-1),fuel=100*(sum((y[4]-.8)*y[1] for x,y in use)/sum((x[4]-.8)*x[1] for x,y in use)-1),oa=100*s([x[10] for x in a]),ob=100*s([x[10] for x in b]),ha=hop(a),hb=hop(b),kc=100*s([x[11]!=y[11] for x,y in zip(a,b)]),fb=100*s([x[12]!=y[12] for x,y in zip(a,b)]),hw=q in P); W.append(w)
        print('   %s %.0f %.0f-%.0f %.2f | %+.1f | %+.1f | %+.2f %+.2f %+.2f | %+.1f %+.1f | %.2f %.1f %.1f | %.0f %.0f; %d %d | %.1f | %.1f'%(os.path.basename(os.path.dirname(q[0]))[:6]+'/'+os.path.basename(q[0])[:7],a[0][0],min(x[1] for x in a),max(x[1] for x in a),max(x[3] for x in a),w['air'],w['fuel'],s(w['t']),min(w['t']),max(w['t']),min(w['c']),max(w['c']),w['bt'],w['du'],w['tq'],w['oa'],w['ob'],w['ha'],w['hb'],w['kc'],w['fb']),Z[0,*q][1] or Z[1,*q][1] or '')
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('F0',not any(b for _,b in Z.values()),'every function ran')
    say('F1',all(abs(w['fuel']-w['air'])<.5 for w in W),'fuel follows the airflow: %.1f to %.1f %% less, %.1f points apart at most'%(-max(w['fuel'] for w in W),-min(w['fuel'] for w in W),max(abs(w['fuel']-w['air']) for w in W)))
    say('F2',all(max(w['t'])<.6 and min(w['t'])>-.4 for w in W),'timing moves by %+.2f to %+.2f degrees, %+.2f on average'%(min(min(w['t']) for w in W),max(max(w['t']) for w in W),sum(sum(w['t'])/len(w['t']) for w in W)/len(W)))
    say('F3',max(w['bt'] for w in W)<.01 and max(w['du'] for w in W)<.1 and max(w['tq'] for w in W)<.1,'boost target, duty and torque request do not move')
    say('F4',all(0<=w['oa']-w['ob']<8 and w['hb']<=w['ha'] for w in W if w['hw']) and all(w['oa']==w['ob'] for w in W if not w['hw']),'highway: a little less open loop, no more changes to it; in boost the same')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
