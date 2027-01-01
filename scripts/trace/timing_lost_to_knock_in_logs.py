#!/usr/bin/env python3
"""Row 336: every stretch with FBKC under 0 in the 20.19c / 20.19e raw logs (not in the repo): how deep, how long, and whether it began within 2.5 s after a fuel cut with the pedal up (shift or lift)."""
import csv,glob,os,statistics as st
from multiprocessing import Pool
K=('time','RPM','FBKC','IPW','MAF')
def read(f):
    o=[]; cut=-99; a=None; p=None
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=tuple(float(r[k]) for k in K)
        except Exception: continue
        if p and x[0]<=p[0]: continue
        if p and x[0]-p[0]>.3: a=None; cut=-99
        elif p:
            dt=x[0]-p[0]
            if x[3]<.9: cut=x[0]
            if x[2]<-.1 and p[2]>=-.1: a=[x[0],x[2],x[0]-cut<2.5,0.,60*x[4]/x[1],x[1]]
            if a and x[2]<-.1: a[1]=min(a[1],x[2]); a[3]+=-x[2]*dt
            if a and x[2]>=-.1: o.append((x[0]-a[0],*a[1:])); a=None
        p=x
    return o
if __name__=='__main__':
    F=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True))
    with Pool(8) as p: A=[x for z in p.map(read,F,1) for x in z]
    for n,v in(('after a fuel cut',[x for x in A if x[2]]),('other',[x for x in A if not x[2]])):
        print(n,len(v)); 
        for lo,hi in((-1.5,0),(-3,-1.5),(-12,-3)):
            w=[x for x in v if lo<=x[1]<hi]
            if w: print('   deepest %.1f to %.1f: %d, back at 0 after %.2f s (middle), %.2f to %.2f; degrees x seconds in all %.0f'%(lo,hi,len(w),st.median(x[0] for x in w),min(x[0] for x in w),max(x[0] for x in w),sum(x[3] for x in w)))
