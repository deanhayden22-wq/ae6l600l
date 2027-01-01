#!/usr/bin/env python3
"""Row 340: the error of each airflow curve point from 2.45 to 4.0 V that explains the logs best, allowing for the straight line the program draws between points.
Calm open loop rows (airflow_curve_in_logs.py) and, from 3.05 V up, rows in pulls too, with the wideband read 0.16, 0.24, 0.32 or 0.48 s later.  Raw logs, not in the repo."""
import csv,glob,os,statistics as st,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import airflow_curve_in_logs as A
LAGS=(.16,.24,.32,.48)
def pulls(f):
    R=[]; o=defaultdict(list)
    for r in csv.DictReader(open(f,errors='replace')):
        try: R.append(tuple(float(r[k]) for k in A.KEY))
        except Exception: pass
    for i,x in enumerate(R):
        if x[6]<3.05 or x[8]<1.5: continue
        k=i
        while k>0 and R[k][0]>x[0]-.4: k-=1
        for lag in LAGS:
            j=i
            while j<len(R)-1 and R[j][0]<x[0]+lag: j+=1
            q=R[k:j+1]; F=[y[2] for y in q]
            if 0<R[j][0]-x[0]<lag+.1 and max(F)-min(F)<=.6 and min(y[6] for y in q)>2.9: o[lag].append((x[6],100*(x[2]/R[j][1]-1)))
    return o
def fit(X,Y,P):
    """P: (volts, error %); medians in bins of 0.02 V, then least squares for the error at the points"""
    B=defaultdict(list); [B[round(m/.02)].append((m,e)) for m,e in P]; D=[(st.mean(m for m,_ in v),st.median(e for _,e in v),min(len(v),200)) for v in B.values() if len(v)>7]
    n=len(X); M=[[0.]*(n+1) for _ in range(n)]
    for i in range(n): M[i][i]=3.
    for m,e,w in D:
        i=max(0,min(n-2,next((k for k in range(n-1) if m<X[k+1]),n-2))); q=min(1,max(0,(m-X[i])/(X[i+1]-X[i]))); g=Y[i]*(1-q)+Y[i+1]*q; c={i:Y[i]*(1-q)/g,i+1:Y[i+1]*q/g}
        for a in c:
            M[a][n]+=w*c[a]*e
            for b in c: M[a][b]+=w*c[a]*c[b]
    for i in range(n):
        for j in range(i+1,n):
            k=M[j][i]/M[i][i]; M[j]=[x-k*y for x,y in zip(M[j],M[i])]
    r=[0.]*n
    for i in reversed(range(n)): r[i]=(M[i][n]-sum(M[i][j]*r[j] for j in range(i+1,n)))/M[i][i]
    return r
FILES=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True))
def result():
    X,Y=A.curve()
    with Pool(8) as p: calm=p.map_async(A.read,FILES,1); pull=p.map(pulls,FILES,1); calm=[(m,e) for v in calm.get() for m,k,e,_ in v if k=='OL' and m>2.4]
    return X,Y,{lag:fit(X,Y,calm+[q for o in pull for q in o[lag]]) for lag in LAGS},sum(len(o[.32]) for o in pull)
if __name__=='__main__':
    X,Y,R,n=result(); s=A.curve('stock')[1]; I=[i for i in range(len(X)) if 2.44<X[i]<4.]; b=[A.bump(X,Y,i) for i in I]; e=[st.mean(R[l][i] for l in LAGS) for i in I]; new=[y/(1+st.mean(R[l][i] for l in LAGS)/100) if i in I else y for i,y in enumerate(Y)]
    print(n,'rows in pulls.  volts | g/s in the tune | reads too much air by %: with lag 0.16, 0.24, 0.32, 0.48 s | bump of the curve % | g/s that would fit | bump then')
    for i,q in zip(I,e): print('  %.3f | %6.1f |'%(X[i],Y[i]),' '.join('%+5.1f'%R[l][i] for l in LAGS),'| %+5.1f | %6.1f | %+5.1f'%(A.bump(X,Y,i),new[i],A.bump(X,new,i)))
    m=lambda v:sum(v)/len(v); c=sum((x-m(b))*(y-m(e)) for x,y in zip(b,e))/(sum((x-m(b))**2 for x in b)*sum((y-m(e))**2 for y in e))**.5; rms=lambda v:(sum(x*x for x in v)/len(v))**.5
    print('bump and error go together: correlation %.2f over %d points; bumps (root mean square) %.1f %% now, %.1f %% after, stock %.1f %%'%(c,len(I),rms(b),rms([A.bump(X,new,i) for i in I]),rms([A.bump(X,s,i) for i in I])))
