#!/usr/bin/env python3
"""Row 557: is the smaller idle throttle since November a shifted throttle zero or air past the throttle?  Logged throttle at the same airflow (brought to one air temperature) with little pressure behind the plate (under 8 psi absolute), by month.
A shifted zero moves the throttle by the same points at every airflow.  A fixed amount of air past it moves the airflow by the same g/s.   plate_or_bypass.py"""
import collections,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import leak_in_logs as K, drive_by_drive as D
GR={'May-5 June':('5-28','5-30','6-3','6-5'),'13-15 June':('6-13','6-15'),'21 June-August':('6-21','7-12','7-15','7-16','7-17','7-18','7-19','7-26','7-29','8-2','8-4','8-8','8-14','8-22'),'20 Nov-December':('11-20','11-24','11-28','12-9','12-31')}
BIN=(3.5,4.5,6,8,10,13,16,20,25,30)
def one(x):
    d,F=x; o=collections.defaultdict(list); top=0
    for f in F:
        last=None
        for r in D.rows(f,('time','RPM','MAF','Throttle','Accelerator','ECT','IAT','MAP')):
            if r is None: last=None; continue
            t,rpm,g,thr,ped,e,i,mp=r
            if last and 0<t-last[0]<.3 and abs(rpm-last[1])<40 and abs(mp-last[2])<.3 and abs(thr-last[3])<.5 and e>165 and mp<8 and rpm>600:
                g*=((i+459.67)/536.67)**.5; k=next((j for j in range(len(BIN)-1) if BIN[j]<=g<BIN[j+1]),None)
                if k is not None: o[k].append(thr)
            top=max(top,thr); last=(t,rpm,mp,thr)
    return d.split(' ')[0],dict(o),top
if __name__=='__main__':
    with Pool(4) as p: R=p.map(one,K.files(),1)
    print('throttle % at airflow g/s (rows)'); print('time |',' | '.join('%g-%g'%(BIN[j],BIN[j+1]) for j in range(len(BIN)-1)),'| largest throttle')
    C={}
    for n,days in GR.items():
        m=collections.defaultdict(list); [m[k].extend(v) for d,o,_ in R if d in days for k,v in o.items()]; C[n]={j:st.median(v) for j,v in m.items() if len(v)>50}; print(n,'|',' | '.join('%.1f (%d)'%(st.median(m[j]),len(m[j])) if len(m[j])>50 else '-' for j in range(len(BIN)-1)),'| %.1f'%max([t for d,_,t in R if d in days] or [0]))
    mid=[(BIN[j]+BIN[j+1])/2 for j in range(len(BIN)-1)]; s=C['21 June-August']; X=[s[j] for j in sorted(s)]; Y=[mid[j] for j in sorted(s)]
    def air(x):
        """g/s the summer engine drew at throttle x; the lowest stretch goes on downwards in a straight line"""
        i=next((i for i in range(len(X)-1) if X[i+1]>=x),len(X)-2); return Y[i]+(Y[i+1]-Y[i])*(x-X[i])/(X[i+1]-X[i])
    print('more air than in summer at the same throttle, g/s (a shifted zero would give a figure that grows with airflow)')
    for n in C:
        if n!='21 June-August': print('  ',n,'|',' | '.join('%+.1f'%(mid[j]-air(C[n][j])) for j in sorted(C[n])))
    for n in C: print('   points of throttle against summer:',n,'|',' | '.join('%+.1f'%(C[n][j]-s[j]) for j in sorted(C[n])))
    print('by day: middle of the same figure over the stretches')
    for d,o,_ in R:
        q=[mid[j]-air(st.median(v)) for j,v in sorted(o.items()) if len(v)>50]
        if len(q)>=5: print('   %s | %+.1f | %s'%(d,st.median(q),' '.join('%+.1f'%x for x in q)))
