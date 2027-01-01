#!/usr/bin/env python3
"""Row 417: roll-on knock in 4th and 5th gear (1600 to 2400 rpm, log load 1.0 to 1.3, warm) by cam group, split by how fast load rises (over the last 0.5 s), so that 20.19e is compared with driving of its own kind.  Same zone and incident rule as pull_away_knock_by_rev.py.  Needs the raw logs.
Row 425 (2027-01-01): 20.19f counts with 20.19e, it has the same cam maps; item 603 was written without it."""
import csv,hashlib,math,re
from multiprocessing import Pool
import pull_away_knock_by_rev as P
rng=P.H.rng; G={'20.15':'cam 21','20.16':'cam 21','20.17':'cam 21','20.17a':'cam 21','20.18':'cam 21','20.19e':'20.19e','20.19f':'20.19e','20.18a':'cam 10','20.19':'cam 10','20.19b':'cam 10','20.19c':'cam 10'}
def one(f):
    o={}; B=[]; last=close=-99.; p=None; h=hashlib.md5(open(f,'rb').read()).hexdigest()
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mph,maf,fb,fl,acc,iat,ect,_,_=[float(r[k]) for k in('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator','IAT','ECT','Timing','avcs')]
        except Exception: continue
        if acc<1.: close=t
        L=60*maf/max(rpm,1); B=[x for x in B if t-.55<=x[0]<t]+[(t,L)]; up=(L-B[0][1])/max(.1,t-B[0][0])
        if p and 0<t-p[0]<.5 and 1600<=rpm<=2400 and 1.<=L<=1.3 and ect>160 and mph>3 and 1000*mph/rpm>=14:
            q=o.setdefault('steady' if up<.1 else 'rising' if up<.5 else 'fast',[0.,0,0.]); q[0]+=t-p[0]; q[2]+=iat*(t-p[0])
            if (p[1]-fb>.2 or .95<p[2]-fl<1.05) and t-close>=.5: q[1]+=t-last>3; last=t
        p=(t,fb,fl)
    return f,h,o
if __name__=='__main__':
    with Pool(11) as p: Z=p.map(one,sorted(P.LOGS),1)
    seen=set(); Q={}
    for f,h,o in Z:
        d=f.split('/')[-2]; m=re.search(r'(20\.\d+[a-f]?)',d); rev=m.group(1) if m else '20.17a' if '17a' in d or d=='6-15' else '?'
        if h in seen or d.startswith(('_','Older')) or d=='wot_pulls' or rev not in G: continue
        seen.add(h)
        for k,v in o.items(): q=Q.setdefault((G[rev],k),[0.,0,0.]); q[:]=[a+b for a,b in zip(q,v)]
    N=('cam 21','20.19e','cam 10'); K=('steady','rising','fast'); print('load rise per second: steady under 0.1, rising 0.1 to 0.5, fast over 0.5 | minutes, incidents, a minute (95 %), intake F')
    for n in N:
        for k in K: s,c,i=Q.get((n,k),[0.,0,0.]); print('   %-7s %-7s| %5.2f %3d | %s'%(n,k,s/60,c,'%.2f (%.2f to %.2f) | %.0f'%(c/(s/60),*rng(c,s/60),i/s) if s>6 else '-'))
    M=sum(Q['20.19e',k][0] for k in K if('20.19e',k)in Q)/60; C=sum(Q['20.19e',k][1] for k in K if('20.19e',k)in Q)
    for n in('cam 21','cam 10'):
        e=sum(Q['20.19e',k][0]/60*Q[n,k][1]/(Q[n,k][0]/60) for k in K if('20.19e',k)in Q and(n,k)in Q and Q[n,k][0]>6); print('20.19e: %d in %.2f min; %s in the same kind of driving would have given %.1f; chance of %d or fewer then: %.1f %%'%(C,M,n,e,C,100*sum(math.exp(-e)*e**i/math.factorial(i) for i in range(C+1))))
    print('20.19e, rate that 95 %% allows at most: %.2f a minute; minutes without an incident needed to get under 0.3: %.0f'%(-math.log(.05)/M if C==0 else rng(C,M)[1],-math.log(.05)/.3))
