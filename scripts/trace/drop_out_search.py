#!/usr/bin/env python3
"""Look through all logs for one-sample drop-outs of MAP and MAF volts (plan row 282).  Read only.  usage: drop_out_search.py LOGFOLDER"""
import csv,glob,os,sys
from collections import Counter
from multiprocessing import Pool
def col(h,*k):
    for n in k:
        for i,x in enumerate(h):
            if x.strip().lower()==n: return i
def job(f):
    try:
        r=csv.reader(open(f,errors='replace')); h=next(r)
    except Exception: return None
    T,P,R,V=col(h,'time'),col(h,'map'),col(h,'rpm'),col(h,'maf(v)')
    if None in(T,P,R,V): return f,None,None,None
    D=[]
    for x in r:
        try: D.append((float(x[T]),float(x[P]),float(x[V]),float(x[R])))
        except Exception: pass
    c=Counter(); ev=[]; lo=[99,99]; dt=sorted(b[0]-a[0] for a,b in zip(D,D[1:]))
    for i in range(1,len(D)-1):
        if D[i][3]<600: continue
        lo=[min(lo[0],D[i][1]),min(lo[1],D[i][2])]
        for j,(n,ths) in enumerate((('MAP',(.5,1,2,4)),('MAFv',(.1,.2,.4,.8)))):
            a,p,b=(D[i+k][j+1] for k in(-1,0,1)); d=min(abs(p-a),abs(p-b))
            if (p-a)*(p-b)>0 and abs(a-b)<ths[0]:
                for t in ths: c[n,t]+=d>t
                if d>ths[2]: ev.append((n,os.path.basename(f),D[i][0],a,p,b,D[i][3]))
    return f,(len(D),dt[len(dt)//2] if dt else 0,lo),c,ev
if __name__=='__main__':
    F=glob.glob(sys.argv[1]+'/**/*.csv',recursive=True); C=Counter(); E=[]; n=k=s=0; lo=[99,99]; d=[]
    with Pool(8) as p:
        for f,a,c,ev in filter(None,p.imap_unordered(job,F,chunksize=8)):
            if a is None: s+=1; continue
            n+=1; k+=a[0]; C+=c; E+=ev; d.append(a[1]); lo=[min(x,y) for x,y in zip(lo,a[2])]
    d.sort(); print('files',n,'samples',k,'without the columns',s,'time step median',d[len(d)//2],'min/max',d[0],d[-1],'lowest MAP, MAF V while running',lo); print(dict(C)); [print(*e) for e in E[:40]]
