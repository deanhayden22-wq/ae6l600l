#!/usr/bin/env python3
"""Row 385: how late wbo2 is, by airflow.  Raw logs 20.18 to 20.19e.
A  fuel cut begins (IPW 0 for 0.6 s or more after 1 s with fuel): time until wbo2 is 1 AFR over its value at the cut (first answer), and until it has made half of the way to its highest value in the cut.
B  fuel comes back: time until wbo2 is 1 AFR under its value in the cut.
C  no cut within 2 s, airflow over 20 g/s: the shift that makes AFR worked out from airflow and injector time fit wbo2 best, in windows of 4 s where it moves by over 0.8 AFR.
D  the same with the logged command FFB instead, where open loop (AFC 0 all the time)."""
import csv,glob,statistics as st,sys
from multiprocessing import Pool
KEY=('time','IPW','wbo2','MAF','RPM','FFB','AFC'); DEAD=.806
def rd(f):
    o=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: o.append(tuple(float(r[k]) for k in KEY))
        except Exception: pass
    return o
def work(f):
    L=rd(f); A=[]; B=[]; C=[]; E=[]; n=len(L); i=30
    if n<500: return A,B,C,E
    while i<n-60:
        if L[i][1]<.05<=L[i-1][1] and all(x[1]>.05 for x in L[i-25:i]) and L[i][0]-L[i-25][0]<2:
            j=i
            while j<n-1 and L[j][1]<.05: j+=1
            d=L[j][0]-L[i][0]; t=(L[i-1][0]+L[i][0])/2; g=st.mean(x[3] for x in L[i-5:i]); w=L[i][2]; top=max(x[2] for x in L[i:j+1])
            if d>=.6 and L[j][0]-t<60 and top>w+3:
                a=next((x[0]-t for x in L[i:j+1] if x[2]>w+1),None); h=next((x[0]-t for x in L[i:j+1] if x[2]>(w+top)/2),None); A.append((g,a,h))
            e=[x for x in L[j:j+50] if x[0]-L[j][0]<1.5]
            if d>=1.5 and L[j-1][2]>17 and all(x[1]>.05 for x in e):
                t=(L[j-1][0]+L[j][0])/2; v=L[j-1][2]; b=next((x[0]-t for x in e if x[2]<v-1),None)
                if b is not None: B.append((st.mean(x[3] for x in e[:max(1,len(e)//3)]),b))
            i=max(j,i+1)
        else: i+=1
    i=0
    while i<n-10:
        k=i
        while k<n and L[k][0]-L[i][0]<4: k+=1
        w=L[i:k]; s=[x for x in L[max(0,i-60):k] if L[i][0]-x[0]<2.5]
        if len(w)>50 and k<n and w[-1][0]-w[0][0]>3.5 and max(b[0]-a[0] for a,b in zip(s,s[1:]))<.15 and all(x[1]>1.2 for x in s) and min(x[3] for x in w)>20:
            y=[x[2] for x in w]; g=st.mean(x[3] for x in w)
            if max(y)-min(y)>.8 and max(y)<16.5:
                def at(t,q):
                    lo,hi=0,len(q)-1
                    while hi-lo>1:
                        m=(lo+hi)//2
                        if q[m][0]<=t: lo=m
                        else: hi=m
                    u=(t-q[lo][0])/max(1e-6,q[hi][0]-q[lo][0]); return q[lo][1]*(1-u)+q[hi][1]*u
                for out,fn in((C,lambda x:x[3]/x[4]/(x[1]-DEAD)),(E,lambda x:x[5])):
                    if out is E and (any(abs(x[6])>.01 for x in s) or max(x[5] for x in w)-min(x[5] for x in w)<.5): continue
                    q=[(x[0],fn(x)) for x in s]; best=[]
                    for z in range(0,81,2):
                        v=[at(x[0]-z/100,q) for x in w]
                        try: best.append((st.correlation(v,y),z/100))
                        except Exception: pass
                    if best and max(best)[0]>.9: out.append((g,max(best)[1],max(best)[0]))
            i=k
        else: i+=max(1,len(w)//4)
    return A,B,C,E
if __name__=='__main__':
    F=[f for f in glob.glob('/home/dean/personal/ae6l600l/logs/*20.1*/**/log0*.csv',recursive=True)]
    A=[];B=[];C=[];E=[]
    with Pool(11) as p:
        for a,b,c,e in p.imap_unordered(work,F): A+=a;B+=b;C+=c;E+=e
    q=lambda v:'%4d %.2f (%.2f to %.2f)'%(len(v),st.median(v),*(st.quantiles(v,n=10)[i] for i in(0,8))) if len(v)>4 else '%4d -'%len(v); M={}
    print('median s (middle 80 %%); %d logs, %d cuts, %d ends of cuts, %d windows'%(len(F),len(A),len(B),len(C))); print('airflow g/s | A first answer | A half way | B fuel back, first answer | C best shift to injector time | D best shift to FFB')
    for lo,hi in((2,6),(6,10),(10,15),(15,25),(25,40),(40,80),(80,140),(140,400)):
        r=[[a for g,a,_ in A if lo<=g<hi and a],[h for g,_,h in A if lo<=g<hi and h],[b for g,b in B if lo<=g<hi],[c for g,c,_ in C if lo<=g<hi],[c for g,c,_ in E if lo<=g<hi]]; M[lo]=[st.median(v) if len(v)>7 else None for v in r]; print('   %3d-%3d | '%(lo,hi)+' | '.join(q(v) for v in r))
    a=[M[k][0] for k in M if M[k][0]]; ok=len(a)>3 and a[0]>a[-1]; print('W1','PASS' if ok else 'FAIL','the delay falls with airflow: %.2f to %.2f s'%(a[0],a[-1])); print('ALL PASS 1' if ok else 'FAIL 1'); sys.exit(not ok)
