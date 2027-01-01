#!/usr/bin/env python3
"""Row 342: flow error and dead time error of new injectors from the first logs after the swap.
   python3 scripts/trace/injector_errors_from_logs.py "logs/<new log folder>" --cc 1000      (cc/min that Injector Flow Scaling was set for)
Without a folder it tests itself on the 20.19c / 20.19e raw logs (not in the repo): each day in turn is given a made-up flow and dead time error and read with the other days as the 'before'.
Only calm warm closed loop points.  Errors are found against the same airflow voltage before the swap.  The pulse is worked out from the airflow, because logged IPW has steps of 0.256 ms.
1.50 to 1.80 V is left out: it moves with the season (item 528)."""
import csv,glob,os,statistics as st,sys
from collections import defaultdict,deque
from multiprocessing import Pool
ROOT='/home/dean/personal/ae6l600l/logs/'; NOW=550.669; KEY=('time','FFB','AFC','AFL','RPM','MAF(V)','MAF','ECT','MPH','IPW')
def read(f):
    o=[]; w=deque(); last=-9
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=tuple(float(r[k]) for k in KEY)
        except Exception: continue
        if w and not 0<x[0]-w[-1][0]<.3: w.clear()
        w.append(x)
        while x[0]-w[0][0]>1.5: w.popleft()
        if x[0]-w[0][0]<1.3 or x[0]-last<.5 or x[7]<165 or min(y[9] for y in w)<.5: continue
        V=[y[5] for y in w]
        if max(V)-min(V)>.06 or min(y[1] for y in w)<14.3 or abs(x[2])<.001: continue
        m=lambda i: st.mean(y[i] for y in w); last=x[0]; v=m(5)
        if v<2.5 and not 1.5<v<1.8: o.append((round(v/.05),60*m(6)/m(4)*4.916,-m(2)-m(3)))
    return os.path.basename(os.path.dirname(f)),o
def bins(P):
    B=defaultdict(list); [B[b].append((pw,e)) for b,pw,e in P]; return {b:(st.median(x[0] for x in v),st.median(x[1] for x in v),len(v)) for b,v in B.items() if len(v)>11}
def solve(new,old,k):
    """new, old: bins of (injector time before the trims, now-time ms; error % = -(AFC + AFL); count); k = new time / old time.
    With T = AFC + AFL: time x (T before - T now) = time x (1 + T now) x flow error + dead time error x (1 + flow error).  Least squares for both.
    Returns flow error %, dead time error ms, scatter %, bands used, shortest and longest pulse"""
    D=[(k*new[b][0],new[b][1],new[b][1]-old[b][1],min(new[b][2],100)**.5) for b in new if b in old]
    if len(D)<5: return None
    R=[(1-e/100,100/p,de,w) for p,e,de,w in D]; aa,ab,bb,ay,by=[sum(w*f(x,y,z) for x,y,z,w in R) for f in(lambda x,y,z:x*x,lambda x,y,z:x*y,lambda x,y,z:y*y,lambda x,y,z:x*z,lambda x,y,z:y*z)]
    q=aa*bb-ab*ab; f=(ay*bb-by*ab)/q; d=(by*aa-ay*ab)/q
    return f,d/(1+f/100),(sum(w*(z-f*x-d*y)**2 for x,y,z,w in R)/sum(w for *_,w in R))**.5,len(D),min(x[0] for x in D),max(x[0] for x in D)
def load(dirs):
    with Pool(8) as p: Z=p.map(read,sorted(f for d in dirs for f in glob.glob(os.path.join(d,'**','log0*.csv'),recursive=True)),1)
    o=defaultdict(list); [o[d].extend(v) for d,v in Z]; return o
if __name__=='__main__':
    a=sys.argv[1:]; cc=float(a[a.index('--cc')+1]) if '--cc' in a else 1000.; k=NOW/cc; before=load(glob.glob(ROOT+'*20.19[ce]*')); new=[x for i,x in enumerate(a) if x!='--cc' and (i==0 or a[i-1]!='--cc')]
    if new:
        o=load(new); r=solve(bins([p for v in o.values() for p in v]),bins([p for v in before.values() for p in v]),k)
        if not r: sys.exit('too few calm closed loop points')
        print('flow: %+.1f %% too much fuel -> set the flow number for %.0f cc/min\ndead time: the table is %+.3f ms too long (take that off every cell near 14 V)\nscatter %.1f %% over %d airflow bands, pulses %.2f to %.2f ms'%(r[0],cc*(1+r[0]/100),*r[1:])); sys.exit()
    FE,DE=4.,.10; print('self test: flow +%.0f %%, dead time table %.2f ms too long, %d cc/min.  day | flow found | dead time found ms | scatter | bands'%(FE,DE,cc)); R=[]
    for d in sorted(before):
        old=bins([p for q,v in before.items() if q!=d for p in v]); r=solve(bins([(b,pw,100-(100-e-100*DE*(1+FE/100)/(k*pw))/(1+FE/100)) for b,pw,e in before[d]]),old,k)
        if r: R.append(r); print('  %-22s | %+.1f | %+.3f | %.1f | %d'%(d,*r[:4]))
    f=[r[0]-FE for r in R]; g=[r[1]-DE for r in R]; print('one day is off by: flow %+.1f to %+.1f %% (typical %.1f), dead time %+.3f to %+.3f ms (typical %.3f)'%(min(f),max(f),st.median(map(abs,f)),min(g),max(g),st.median(map(abs,g))))
