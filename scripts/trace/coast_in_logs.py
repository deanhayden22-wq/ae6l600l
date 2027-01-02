#!/usr/bin/env python3
"""Row 567: closed pedal coasting in gear, warm, speed falling slowly: throttle, airflow and intake pressure by rpm, for the June leak drives, the summer and the drives since November.   coast_in_logs.py"""
import collections,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import leak_in_logs as K, drive_by_drive as D
from plate_or_bypass import GR
B=(1200,1600,2000,2400,2800,3200,3600)
def one(x):
    d,F=x; o=collections.defaultdict(list)
    for f in F:
        since=None; h=[]
        for r in D.rows(f,('time','RPM','MAF','Throttle','Accelerator','ECT','IAT','MAP')):
            if r is None: since=None; h=[]; continue
            t,rpm,g,thr,ped,e,i,mp=r
            if ped>.6 or e<165 or rpm<1100: since=None; h=[]; continue
            if since is None: since=t
            h.append((t,rpm)); h=[q for q in h if t-q[0]<1.]
            drop=h[0][1]-rpm
            if t-since>1.5 and 10<drop<220 and h[-1][0]-h[0][0]>.7:
                k=next((j for j in range(len(B)-1) if B[j]<=rpm<B[j+1]),None)
                if k is not None: o[k].append((thr,g*((i+459.67)/536.67)**.5,mp))
    return d.split(' ')[0],dict(o)
if __name__=='__main__':
    with Pool(4) as p: R=p.map(one,K.files(),1)
    print('closed pedal in gear: throttle %, airflow g/s, pressure psi absolute (rows)'); print('time | '+' | '.join('%d-%d'%(B[j],B[j+1]) for j in range(len(B)-1)))
    for n,days in GR.items():
        m=collections.defaultdict(list); [m[k].extend(v) for d,o in R if d in days for k,v in o.items()]
        print(n,'|',' | '.join('%.1f, %.1f, %.1f (%d)'%(*[st.median(z) for z in zip(*m[j])],len(m[j])) if len(m[j])>50 else '-' for j in range(len(B)-1)))
