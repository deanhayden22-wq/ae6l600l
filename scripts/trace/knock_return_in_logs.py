#!/usr/bin/env python3
"""Sizes of the FBKC and FLKC steps in the logs and milliseconds between two return steps (plan row 286).  Read only.  usage: knock_return_in_logs.py LOGFOLDER [name part]"""
import csv,glob,os,sys
from collections import Counter
from multiprocessing import Pool
def job(f):
    try:
        r=csv.reader(open(f,errors='replace')); h=[x.strip() for x in next(r)]; ix=[h.index(n) for n in ('time','RPM','FBKC','FLKC','IAM','load')]
    except Exception: return None
    D=[]
    for x in r:
        try: D.append(tuple(float(x[i]) for i in ix))
        except Exception: pass
    if len(D)<50: return None
    k=.001 if D[-1][0]-D[0][0]>20*len(D)*.05 else 1.
    out={}
    for j,up in ((2,.35),(3,.25)):
        steps=Counter(); wait=[]; half=None
        for a,b in zip(D,D[1:]):
            dt=(b[0]-a[0])*k
            if dt<0 or dt>1: half=None; continue
            if half is not None: half+=dt*1000
            d=round(b[j]-a[j],2)
            if d: steps[d]+=1
            if d and abs(d-up)<.03:
                if half is not None: wait.append((round(half,1),round(b[1])))
                half=0.
            elif d: half=None
        out[j]=(steps,wait)
    return f,out,min(x[4] for x in D)
if __name__=='__main__':
    F=[f for f in glob.glob(sys.argv[1]+'/**/*.csv',recursive=True) if len(sys.argv)<3 or sys.argv[2] in f]; T={2:(Counter(),[]),3:(Counter(),[])}; n=0; lo=9
    with Pool(8) as p:
        for r in filter(None,p.imap_unordered(job,F)):
            n+=1; lo=min(lo,r[2])
            for j in T: T[j][0].update(r[1][j][0]); T[j][1].extend(r[1][j][1])
    print('files',n,'lowest IAM',lo)
    for j,nm in ((2,'FBKC'),(3,'FLKC')):
        w=sorted(x[0] for x in T[j][1]); print(nm,'steps',T[j][0].most_common(14)); print('   return waits',len(w),'ms: 5, 25, 50, 75, 95 %',[w[int(len(w)*q)] for q in (.05,.25,.5,.75,.95)] if w else None)
