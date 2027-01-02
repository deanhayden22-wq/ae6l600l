#!/usr/bin/env python3
"""Row 526: how uneven is logged airflow at steady load, and what would timing do with a shorter load lag (item 710)?  Raw logs of 20.19c, e and f (not in the repo).
Scatter = half the spread of row to row differences (standard deviation / root 2) in stretches of 15 rows (0.5 to 1 s) with the pedal within 1 point, rpm within 60 and pressure within 0.4 psi; rows lie one or more half turns apart, so they count as independent.
A lag of k per half turn passes root(k / (2 - k)) of such noise (a fact of first-order lags); timing per load from the 20.19e map.   lag_noise_in_logs.py"""
import csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
BANDS=((0,8.,'vacuum under 8 psi absolute'),(8,13.,'8 to 13'),(13,18.,'13 to 18'),(18,24.,'18 to 24'),(24,40.,'over 24'))
def one(f):
    if not re.search(r'20\.19[cef]',f): return []
    R=[]; out=[]
    for q in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(q[x]) for x in('time','RPM','Accelerator','MAP','MAF')])
        except Exception: pass
    i=0
    while i+15<len(R):
        w=R[i:i+15]; sp=lambda k: max(r[k] for r in w)-min(r[k] for r in w)
        if .4<w[-1][0]-w[0][0]<1.6 and sp(1)<=60 and sp(2)<=1 and sp(3)<=.4 and w[0][1]>1200 and w[0][2]>2:
            x=[r[4]*60/r[1] for r in w]; d=[b-a for a,b in zip(x,x[1:])]; out.append((st.fmean(r[3] for r in w),st.fmean(r[1] for r in w),st.fmean(x),st.pstdev(d)/2**.5)); i+=15
        else: i+=3
    return out
if __name__=='__main__':
    F=[f for f in sorted(glob.glob(C.LOGS+'**/log0*.csv',recursive=True)) if '_stale' not in f]
    with Pool(3) as p: X=[x for o in p.imap(one,F,2) for x in o]
    B='Base Timing Primary Non-Cruise'; v='20.19e'; T=(C.DF.get(B).read(C.ROM[v]),*C.A(B,v)); L=lambda x,y:C.two(T[0],T[1],T[2],x,y); K=(.09,.18,.36,1.)
    print(len(X),'steady stretches of 15 rows'); print('psi absolute | stretches | load | scatter of load, median and 90 % | timing per 0.1 load | scatter of timing (one standard deviation) with k',*K)
    for a,b,n in BANDS:
        Y=[x for x in X if a<=x[0]<b]
        if len(Y)<5: print(n,'|',len(Y),'too few'); continue
        s=sorted(y[3] for y in Y); g=st.fmean(abs(L(y[2]+.05,y[1])-L(y[2]-.05,y[1])) for y in Y); m=s[len(s)//2]
        print(n,'|',len(Y),'| %.2f | %.3f %.3f | %.2f |'%(st.fmean(y[2] for y in Y),m,s[int(len(s)*.9)],g),*('%.2f'%(g*10*m*(k/(2-k))**.5) for k in K))
