#!/usr/bin/env python3
"""Row 532: how late is logged airflow against manifold pressure in quick pedal presses?  Raw logs of 20.19c, e, f (not in the repo).
Airflow per turn belonging to a pressure and rpm comes from steady rows (cells of 1 psi x 400 rpm).  In each press (throttle +15 points within 0.35 s, pressure +4 psi within 1 s) logged airflow per turn is fitted as
a x steady value + b x rate of pressure rise / rpm (air that fills the pipes), both moved by a time of -200 to +200 ms; the time with the smallest rest wins.  + = airflow comes after pressure.   airflow_late_in_logs.py"""
import collections,csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
SH=range(-200,201,20)
def rows(f):
    R=[]
    for q in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(q[x]) for x in('time','RPM','Throttle','MAP','MAF')])
        except Exception: pass
    return R
def steady(f):
    R=rows(f); o=[]
    for i in range(12,len(R),3):
        a,r=R[i-12],R[i]
        if .2<r[0]-a[0]<1.2 and abs(r[1]-a[1])<80 and abs(r[2]-a[2])<1 and abs(r[3]-a[3])<.4 and r[1]>1200: o.append((r[3],r[1],r[4]*60/r[1]))
    return o
def at(T,V,t):
    import bisect
    i=min(len(T)-2,max(0,bisect.bisect_right(T,t)-1)); w=(t-T[i])/max(1e-6,T[i+1]-T[i]); return V[i]+(V[i+1]-V[i])*max(0,min(1,w))
def fit(x,y,d):
    yy=sum(a*a for a in y); dd=sum(a*a for a in d); yd=sum(a*b for a,b in zip(y,d)); xy=sum(a*b for a,b in zip(x,y)); xd=sum(a*b for a,b in zip(x,d)); D=yy*dd-yd*yd
    if D<=1e-9: return None
    a=(xy*dd-xd*yd)/D; b=(xd*yy-xy*yd)/D; return (sum((p-a*q-b*r)**2 for p,q,r in zip(x,y,d))/len(x))**.5,a,b
def press(j):
    f,G=j; R=rows(f); o=[]; i=10
    while i<len(R)-5:
        k=i
        while k<len(R)-1 and R[k][0]-R[i][0]<.35: k+=1
        n=k
        while n<len(R)-1 and R[n][0]-R[i][0]<1.: n+=1
        if R[i][1]>1500 and R[k][2]-R[i][2]>=15 and R[n][3]-R[i][3]>=4 and .9<R[n][0]-R[i][0]<1.2 and max(b[0]-a[0] for a,b in zip(R[max(0,i-8):n+8],R[max(0,i-7):n+9]))<.12:
            w=R[max(0,i-8):n+8]; T=[r[0] for r in w]; Y=[]
            for r in w:
                v=[(G[c],1/(.05+abs(c[0]+.5-r[3])+abs(c[1]*400+200-r[1])/400)) for c in((int(r[3])+a,int(r[1]//400)+b) for a in(-1,0,1) for b in(-1,0,1)) if c in G]
                Y.append(sum(a*b for a,b in v)/sum(b for _,b in v) if v else None)
            if None not in Y:
                D=[0]+[(b[3]-a[3])/(b[0]-a[0])*60/b[1] for a,b in zip(w,w[1:])]; I=[r for r in w if R[i][0]-.05<=r[0]<=R[n][0]-.2]; B={}
                for s in SH:
                    g=fit([r[4]*60/r[1] for r in I],[at(T,Y,r[0]-s/1000) for r in I],[at(T,D,r[0]-s/1000) for r in I])
                    if g: B[s]=g
                if len(I)>=8 and B: s=min(B,key=lambda z:B[z][0]); o.append((s,R[i][1],*B[s],B.get(0,(9,))[0],R[n][3]))
            i=n
        i+=1
    return o
if __name__=='__main__':
    F=[f for f in sorted(glob.glob(C.LOGS+'**/log0*.csv',recursive=True)) if '_stale' not in f and re.search(r'20\.19[cef]',f)]
    with Pool(3) as p:
        A=collections.defaultdict(list); [A[int(x[0]),int(x[1]//400)].append(x[2]) for o in p.imap(steady,F,2) for x in o]; G={k:st.median(v) for k,v in A.items() if len(v)>=8}
        X=[x for o in p.imap(press,[(f,G) for f in F],2) for x in o]
    print(len(G),'cells from steady rows,',len(X),'presses'); print('rpm at the press | presses | time of airflow after pressure ms: a quarter below, middle, a quarter above | rest with that time, with 0 | pipe volume term b')
    for a,b in((1500,2500),(2500,3500),(3500,5000),(5000,8000),(0,9999)):
        q=sorted((x for x in X if a<=x[1]<b),key=lambda x:x[0])
        if len(q)>7: print('%d-%d | %d | %d %d %d | %.3f %.3f | %.3f'%(a,b,len(q),q[len(q)//4][0],q[len(q)//2][0],q[3*len(q)//4][0],st.median(x[2] for x in q),st.median(x[5] for x in q),st.median(x[4] for x in q)))
