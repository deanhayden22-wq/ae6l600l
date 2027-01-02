#!/usr/bin/env python3
"""Row 491: where does the car run past the end of a table, and where does a table end far beyond anything the car does?  Axis ends of every defined table whose axis is rpm, load, manifold pressure, coolant, intake air, speed, pedal, requested torque or airflow, against what the logs of 20.19c, e, f hold (all rows with the engine running; 0.1 % and 99.9 % of the time, and the extreme).
Past an end the ECU uses the last cell.   table_edges.py [20.19e]"""
import csv,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[os.path.join(H,'..'),H]
import defs,cells_used_in_logs as C,compare_on_engine as E
COL={'rpm':('RPM',),'load':('load',),'map':('MAP',),'ect':('ECT',),'iat':('IAT',),'mph':('MPH',),'pedal':('Accelerator',),'torque':('RQTQ',),'maf':('MAF',),'atm':('ATM(psi)',)}
def one(f):
    o={}
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd,[]); ix={k:hd.index(c) for k,cs in COL.items() for c in cs if c in hd}
        if 'time' not in hd or 'rpm' not in ix: return o
        t0=hd.index('time'); last=None
        for r in rd:
            try: t=float(r[t0]); v={k:float(r[i]) for k,i in ix.items()}
            except (ValueError,IndexError): last=None; continue
            dt=t-last if last is not None else 0; last=t
            if not 0<dt<.5 or v['rpm']<500: continue
            if 'map' in v: v['rel']=v['map']-v.get('atm',14.4)
            if 'load' not in v and 'maf' in v: v['load']=v['maf']*60/v['rpm']
            for k,x in v.items(): d=o.setdefault(k,{}); b=round(x,1 if k in('load','map','atm','rel') else 0); d[b]=d.get(b,0)+dt
    return o
def kind(a):
    n=(a.name or '').lower()
    for k,p in(('rpm','engine speed|rpm'),('load','engine load'),('torque','requested torque'),('pedal','accelerator'),('atm','atmospheric'),('rel','manifold pressure'),('ect','coolant'),('iat','intake temp'),('mph','vehicle speed'),('maf','mass airflow')):
        if re.search(p,n): return k
if __name__=='__main__':
    r=E.rom(sys.argv[1] if len(sys.argv)>1 else '20.19e'); T={}
    with Pool(3) as p:
        for o in p.imap_unordered(one,C.files(),1):
            for k,d in o.items():
                for b,s in d.items(): T.setdefault(k,{}); T[k][b]=T[k].get(b,0)+s
    R={}
    for k,d in T.items():
        n=sum(d.values()); c=0; lo=hi=None
        for b in sorted(d):
            c+=d[b]
            if lo is None and c>=.001*n: lo=b
            if hi is None and c>=.999*n: hi=b
        R[k]=(min(d),lo,hi,max(d)); print('%-7s lowest %.1f, 0.1 %% %.1f, 99.9 %% %.1f, highest %.1f   (%.1f h)'%(k,min(d),lo,hi,max(d),n/3600))
    seen={}; print()
    for t in defs.load().tables:
        if not t.address or t.n_cells<3 or re.search(r'Scaling|Imm\.|Cranking|Idle Speed Stability',t.name): continue   # sensor curves, small mixed tables, starting
        for a in t.axes:
            k=kind(a)
            if k not in R or (k=='rpm' and 'atio' in t.name and len(a.read(r))<2): continue
            try: q=a.read(r); v=t.read(r)
            except Exception: continue
            if not q or not isinstance(q[0],(int,float)) or (k=='rpm' and max(q)<600): continue
            seen.setdefault((k,a.units if hasattr(a,'units') else '',round(min(q),2),round(max(q),2)),[]).append(t.name)
    for (k,u,lo,hi),n in sorted(seen.items(),key=str):
        d=T[k]; tot=sum(d.values()); ab=sum(s for b,s in d.items() if b>hi); be=sum(s for b,s in d.items() if b<lo)
        print('%-7s %8s to %-8s  above %6.0f s, below %6.0f s  %d tables: %s'%(k,lo,hi,ab,be,len(n),'; '.join(n)[:330]))
