#!/usr/bin/env python3
"""Row 575, control: the car standing and warm, revved over 1700 rpm, pedal off.  Lowest speed in the next 5 s, by season (raw logs, not in the repo).   standing_revs_in_logs.py"""
import os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import leak_in_logs as K, drive_by_drive as D
from plate_or_bypass import GR
def one(x):
    d,F=x; o=[]
    for f in F:
        R=[r for r in D.rows(f,('time','RPM','MPH','Accelerator','ECT','Throttle')) if r is not None]
        i=1
        while i<len(R):
            a,b=R[i-1],R[i]
            if a[3]>1>=b[3] and b[4]>165 and b[1]>1700:
                w=[r for r in R[i:i+400] if 0<=r[0]-b[0]<=5]; back=[r for r in R[max(0,i-200):i] if b[0]-r[0]<3]
                if w and w[-1][0]-b[0]>4 and all(r[2]<1 for r in w+back) and all(r[3]<1 for r in w):
                    o.append((round(b[1]),round(min(r[1] for r in w)),round(w[-1][1]))); i+=len(w)
            i+=1
    return d,sorted(set(o))
if __name__=='__main__':
    with Pool(4) as p: R=p.map(one,K.files(),1)
    for n,days in GR.items():
        q=[x for d,o in R if d.split(' ')[0] in days for x in o]
        print(n,'|',len(q),'revs | lowest speed: middle %d, lowest %d'%(st.median(x[1] for x in q),min(x[1] for x in q)) if q else 'none')
        print('    (pedal off at, lowest, after 5 s)',*q[:40])
