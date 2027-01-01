#!/usr/bin/env python3
"""Which correction answered a knock in the logs, by engine speed and load (plan row 286).  A drop of FBKC by 1.4, or a drop of FLKC by 0.98 to 1.02 with FBKC at 0.  Read only.  usage: knock_answers_in_logs.py LOGFOLDER [name part]"""
import csv,glob,sys
from collections import Counter
from multiprocessing import Pool
def job(f):
    try:
        r=csv.reader(open(f,errors='replace')); h=[x.strip() for x in next(r)]; ix=[h.index(n) for n in ('time','RPM','FBKC','FLKC','load','IAT')]
    except Exception: return None
    p=None; ev=set(); q=[]
    for x in r:
        try: v=[float(x[i]) for i in ix]
        except Exception: p=None; continue
        q=(q+[v])[-8:]
        if p and len(q)==8:
            acc=(v[1]-q[0][1])/max(1e-6,(v[0]-q[0][0]))*(1000 if v[0]-q[0][0]>5 else 1)
            for j,n,d in ((2,'FBKC',1.4),(3,'FLKC',1.01)):
                if abs(p[j]-v[j]-d)<.03 and (j==2 or v[2]==0): ev.add((n,round(v[0],2),v[1],round(v[4],2),round(acc),round(p[j],2),round(v[j],2)))
        p=v
    return ev
if __name__=='__main__':
    F=[f for f in glob.glob(sys.argv[1]+'/**/*.csv',recursive=True) if len(sys.argv)<3 or sys.argv[2] in f]; E=set()
    with Pool(8) as p:
        for e in filter(None,p.imap_unordered(job,F)): E|=e
    box=lambda e:('1700 to 4400 rpm, load 1.3 to 2.8' if 1700<=e[2]<=4400 and 1.3<=e[3]<=2.8 else 'learning range outside that box' if 1600<=e[2]<=6300 and 1.3<=e[3]<=3.45 else 'load under 1.3 or speed outside the learning range')
    C=Counter((box(e),e[0]) for e in E); print('files',len(F),'different knock answers',len(E)); [print('  ',k[0],k[1],v) for k,v in sorted(C.items())]
    for e in sorted(E,key=lambda e:e[2]):
        if e[0]=='FLKC' and box(e)[0]!='l' or e[0]=='FBKC' and box(e)[:3]=='lea': print('     ',e)
