#!/usr/bin/env python3
"""Row 408: two open points of items 528 and 589 that old logs can settle.  Needs the raw logs.
 1. Did the airflow signal itself change between 8-22 and 11-20?  Airflow per (manifold pressure x rpm / absolute intake temperature) in the same boxes of rpm and pressure, same cam (20.19c both times), by airflow sensor voltage.
 2. Cam 21 against cam 10 in the pull-away and roll-on zone after the June repairs only: 20.18 (6-21 to 7-12) against 20.18a (7-15 to 7-18)."""
import csv,glob,hashlib,math,os,sys
from collections import defaultdict
from multiprocessing import Pool
import pull_away_knock_by_rev as P
ROOT='/home/dean/personal/ae6l600l/logs/'; OLD=('7-29 20.19c','8-2 20.19c','8-4 20.19c','8-4 2 20.19c','8-8 20.19c','8-14 weekend 20.19c','8-22 20.19c'); NEW=('11-20 20.19c',)
def air(f):
    o=defaultdict(lambda:[0,0.,0.,0.,0.]); L=[]; h=hashlib.md5(open(f,'rb').read()).hexdigest()
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mp,maf,v,iat,ect,atm,c=[float(r[k]) for k in('time','RPM','MAP','MAF','MAF(V)','IAT','ECT','ATM(psi)','avcs')]
        except Exception: continue
        L=(L+[(t,rpm,mp,maf)])[-13:]
        if len(L)<13 or ect<170 or rpm<1500 or L[-1][0]-L[0][0]>.8: continue
        if max(abs(x[1]-rpm) for x in L)>40 or max(abs(x[2]-mp) for x in L)>.3 or max(abs(x[3]/maf-1) for x in L if maf>0)>.03: continue
        q=o[round(rpm/200)*200,round(mp/.5)*.5]; ve=maf*(iat+459.67)/(mp*rpm)
        for i,x in enumerate((1,ve,v,iat,c)): q[i]+=x
    return f,h,{k:list(v) for k,v in o.items()}
if __name__=='__main__':
    T={k:sorted(x for d in D for x in glob.glob(ROOT+d+'/log0*.csv')) for k,D in(('old',OLD),('new',NEW))}
    with Pool(11) as p: A=p.map(air,T['old']+T['new'],1); B=p.map(P.one,sorted(x for x in P.LOGS if ' 20.18/' in x or ' 20.18a/' in x),1)
    seen=set(); S={'old':defaultdict(lambda:[0.]*5),'new':defaultdict(lambda:[0.]*5)}; D=defaultdict(lambda:defaultdict(lambda:[0.]*5))
    for f,h,o in A:
        if h in seen: continue
        seen.add(h); d=os.path.basename(os.path.dirname(f)); w='new' if d in NEW else 'old'
        for k,v in o.items():
            for q in(S[w][k],D[d][k]):
                for i in range(5): q[i]+=v[i]
    com=[k for k in S['new'] if S['new'][k][0]>=25 and S['old'][k][0]>=25]; m=lambda w,k,i:S[w][k][i]/S[w][k][0]
    print('1. calm driving, same boxes of rpm (200) and manifold pressure (0.5 psi):',len(com),'boxes'); print('   sensor volts | boxes, rows old, new | airflow per pressure x rpm / temperature, new against old % | intake F old, new | cam old, new')
    for a in(1.3,1.5,1.6,1.7,1.8,1.9,2.,2.2,2.4,2.6):
        b={1.3:1.5,1.5:1.6,1.6:1.7,1.7:1.8,1.8:1.9,1.9:2.,2.:2.2,2.2:2.4,2.4:2.6,2.6:3.2}[a]; K=[k for k in com if a<=m('old',k,2)<b]
        if not K: continue
        w={k:min(S['old'][k][0],S['new'][k][0]) for k in K}; W=sum(w.values()); r=sum(w[k]*(m('new',k,1)/m('old',k,1)-1) for k in K)/W; g=lambda s,i:sum(w[k]*m(s,k,i) for k in K)/W; print('   %.1f to %.1f | %3d %6d %6d | %+5.1f | %3.0f %3.0f | %4.1f %4.1f'%(a,b,len(K),sum(S['old'][k][0] for k in K),sum(S['new'][k][0] for k in K),100*r,g('old',3),g('new',3),g('old',4),g('new',4)))
    print('   each day against all old days together, same boxes:')
    for d in OLD+NEW:
        K=[k for k in D[d] if D[d][k][0]>=15 and S['old'][k][0]>=40]
        if len(K)<4: continue
        w={k:D[d][k][0] for k in K}; W=sum(w.values()); print('      %-20s %3d boxes  %+5.1f %%, intake %3.0f F'%(d,len(K),100*sum(w[k]*(D[d][k][1]/D[d][k][0]/m('old',k,1)-1) for k in K)/W,sum(w[k]*D[d][k][3]/D[d][k][0] for k in K)/W))
    Q=defaultdict(lambda:[0.,0]); seen=set()
    for f,h,o,_ in B:
        if h in seen or '/_' in f: continue
        seen.add(h)
        for k,v in o.items(): q=Q['20.18a' if '20.18a' in f else '20.18',k]; q[0]+=v[0]/60; q[1]+=v[1]
    print('2. after the repairs of June, 1600 to 2400 rpm, load 1.0 to 1.3:')
    for k in('low','high'):
        (M,N),(m_,n)=Q['20.18',k],Q['20.18a',k]; t=n+N; s=m_/(m_+M); print('   %s gears: cam 21 (20.18) %d in %.1f min, cam 10 (20.18a) %d in %.1f min; chance of so few or fewer with cam 10 if the cam did not matter: %.2f %%'%(k,N,M,n,m_,100*sum(math.comb(t,i)*s**i*(1-s)**(t-i) for i in range(n+1))))
