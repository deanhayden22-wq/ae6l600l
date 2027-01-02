#!/usr/bin/env python3
"""Row 1712: what one degree of intake cam is worth in air, from the raw logs (not in the repo, read only).
At the same rpm (200 wide) and manifold pressure (0.5 psi) the logs hold different cam angles, because the cam maps changed between revisions and the cam lags.  Filling = g per turn x intake temperature / pressure.
Steady warm rows only.  In each cell of rpm x pressure the filling is set against the angle; slopes are joined over cells, and once more with each drive day's own level taken out.
cam_air_in_logs.py [workers]"""
import csv,math,os,sys,collections,statistics as st,random
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import leak_in_logs as K
def one(k):
    d,F=k; o=[]
    for f in F:
        L=[]; 
        for q in csv.DictReader(open(f,errors='replace')):
            try: r=[float(q[c]) for c in('time','RPM','MAF','MAP','IAT','ECT','avcs','Throttle','ATM(psi)','Accelerator','Timing','FBKC','FLKC')]
            except Exception: L=[]; continue
            if L and not 0<r[0]-L[-1][0]<.5: L=[]
            L.append(r)
            while r[0]-L[0][0]>1.: L.pop(0)
            if r[0]-L[0][0]<.6 or r[5]<165 or r[1]<1200 or r[9]<1: continue
            if max(x[1] for x in L)-min(x[1] for x in L)>60 or max(x[3] for x in L)-min(x[3] for x in L)>.4 or max(x[6] for x in L)-min(x[6] for x in L)>1.5: continue
            g=st.mean(x[2] for x in L); rpm=st.mean(x[1] for x in L); p=st.mean(x[3] for x in L); load=60*g/rpm
            o.append((d,int(rpm//200)*200,round(p*2)/2,st.mean(x[6] for x in L),math.log(load*((r[4]-32)/1.8+273)/p),load,st.mean(x[7] for x in L)))
    return o
def fit(R,day):
    """slope of ln(filling) per degree: cell levels (and day levels) taken out in turns"""
    x=[r[3] for r in R]; y=[r[4] for r in R]
    for _ in range(12 if day else 1):
        for key in((lambda r:(r[1],r[2])),)+(((lambda r:r[0]),) if day else ()):
            G=collections.defaultdict(list)
            for i,r in enumerate(R): G[key(r)].append(i)
            for I in G.values():
                a=sum(x[i] for i in I)/len(I); b=sum(y[i] for i in I)/len(I)
                for i in I: x[i]-=a; y[i]-=b
    s=sum(v*v for v in x); return sum(a*b for a,b in zip(x,y))/s if s else 0.,math.sqrt(s/len(x))
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 5) as p: D=p.map(one,K.files(),1)
    A=[r for d in D for r in d]; print(len(A),'steady warm rows on',sum(1 for d in D if d),'drive days')
    Z={'light cruise: load 0.3 to 0.8, 1800 to 3400 rpm':lambda r:.3<=r[5]<.8 and 1800<=r[1]<3400,'middle: load 0.8 to 1.3, 1800 to 3400 rpm':lambda r:.8<=r[5]<1.3 and 1800<=r[1]<3400,'boost: load 1.3 and up, 2000 to 4400 rpm':lambda r:r[5]>=1.3 and 2000<=r[1]<4400,'from 4400 rpm, load 0.8 and up':lambda r:r[1]>=4400 and r[5]>=.8}
    random.seed(1)
    for n,f in Z.items():
        R=[r for r in A if f(r)]; days=sorted({r[0] for r in R})
        if len(R)<100: print(n,'| only',len(R),'rows'); continue
        a,s=fit(R,0); b,s2=fit(R,1); B=[]
        by=collections.defaultdict(list); [by[r[0]].append(r) for r in R]
        for _ in range(40):
            q=[r for i,d in enumerate(random.choices(days,k=len(days))) for r in by[d]]; B.append(fit(q,0)[0])
        B.sort(); q=sorted(r[3] for r in R)
        print('%s\n   %d rows, %d days, angle 5 to 95 %%: %.0f to %.0f, spread inside a cell %.1f deg | filling per degree %+.2f %% (days drawn again, 5 to 95 %%: %+.2f to %+.2f); with each day\'s level out %+.2f %% (spread %.1f)'%(n,len(R),len(days),q[len(q)//20],q[-len(q)//20],s,100*a,100*B[2],100*B[37],100*b,s2))
