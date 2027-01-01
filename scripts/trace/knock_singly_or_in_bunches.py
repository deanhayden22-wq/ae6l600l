#!/usr/bin/env python3
"""Row 411: do knock incidents in the highway zone (5th gear, 3100 to 3600 rpm, log load 0.90 to 1.15) come singly or in bunches?  Zone time of each log is run together; the spread of counts in windows of 2, 5 and 10 minutes and the gaps between incidents
are held against the same number of incidents thrown in by dice, first over all logs, then only within each day (then a day with more knock does not count as a bunch).  Then: how often score_log.py is wrong if they come so.  Needs the raw logs."""
import csv,glob,hashlib,os,random,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import score_log as S
LOGS=[x for p in('*/log0*.csv','April/*/log0*.csv') for x in glob.glob('/home/dean/personal/ae6l600l/logs/'+p) if '/_' not in x and '/wot' not in x]
def one(f):
    z=0.; ev=[]; last=close=-99.; p=None; h=hashlib.md5(open(f,'rb').read()).hexdigest()
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mph,maf,fb,fl,acc=[float(r[k]) for k in('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator')]
        except Exception: continue
        if acc<1.: close=t
        if p and 0<t-p[0]<.5 and 3100<=rpm<=3600 and .9<=60*maf/rpm<=1.15 and 23.<=1000*mph/rpm<=27.:
            z+=t-p[0]
            if (p[1]-fb>.2 or .95<p[2]-fl<1.05) and t-close>=1.5:
                if t-last>3: ev.append(z)
                last=t
        p=(t,fb,fl)
    return f,h,z,ev
def disp(E,T,w):
    n=int(T//w); c=[0]*n
    for x in E:
        if x<n*w: c[int(x//w)]+=1
    m=sum(c)/n; return sum((x-m)**2 for x in c)/(n-1)/m if m and n>1 else 0.
def short(E,g): E=sorted(E); return sum(b-a<g for a,b in zip(E,E[1:]))
if __name__=='__main__':
    with Pool(11) as p: Z=p.map(one,sorted(LOGS),1)
    seen=set(); D=defaultdict(lambda:[0.,[]])
    for f,h,z,ev in Z:
        if h in seen or not z: continue
        seen.add(h); d=D[os.path.basename(os.path.dirname(f))]; d[1]+=[d[0]+x for x in ev]; d[0]+=z
    E=[]; T=0.; P=[]
    for d,(z,ev) in D.items(): P.append((T,z,len(ev))); E+=[T+x for x in ev]; T+=z
    print('%d incidents in %.0f minutes, %d days with time in the zone; most on one day:'%(len(E),T/60,len(D)),', '.join('%s %d in %.0f min'%(d,len(v[1]),v[0]/60) for d,v in sorted(D.items(),key=lambda q:-len(q[1][1]))[:6]))
    random.seed(7); N=4000; free=[[random.uniform(0,T) for _ in E] for _ in range(N)]; day=[[a+random.uniform(0,z) for a,z,n in P for _ in range(n)] for _ in range(N)]; F=[(('spread in windows of %d min'%w),lambda e,w=w:disp(e,T,60*w)) for w in(2,5,10)]+[('gaps under %d s'%g,lambda e,g=g:short(e,g)) for g in(20,60)]
    print('measure | logs | dice over all: mean, chance of so much or more | dice within each day: mean, chance'); res={}
    for n,f in F:
        x=f(E); a=[f(e) for e in free]; b=[f(e) for e in day]; res[n]=x; print('   %-28s %5.2f | %5.2f %5.1f %% | %5.2f %5.1f %%'%(n,x,sum(a)/N,100*sum(q>=x-1e-9 for q in a)/N,sum(b)/N,100*sum(q>=x-1e-9 for q in b)/N))
    k=max(1.,res['spread in windows of 10 min']); print('score_log.py with nothing changed, 30 new minutes, when the rate itself wanders so that 10 minutes spread %.2f times as wide as dice:'%k)
    for v in(1.,k,2.):
        w=[0,0]; n=4000
        for _ in range(n):
            def draw(m):
                c=0
                for _ in range(round(m/10)):
                    l=3.3 if v<=1 else random.gammavariate(3.3/(v-1),v-1); t=0.
                    while 1:
                        t+=random.expovariate(1.)
                        if t>l: break
                        c+=1
                return c
            q=S.verdict(draw(30),30.,draw(50),50.); w[0]+=q[0]=='F'; w[1]+=q[0]=='M'
        print('   spread %.2f: wrong FEWER %.1f %%, wrong MORE %.1f %%'%(v,100*w[0]/n,100*w[1]/n))
