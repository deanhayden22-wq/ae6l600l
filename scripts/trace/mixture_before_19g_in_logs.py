#!/usr/bin/env python3
"""Row 429: what 20.19g's lower airflow curve (2.83 to 3.52 V) does to the open loop mixture, predicted from the logs of 20.19f and 20.19e.  Needs the raw logs.
Steady open loop rows (command and sensor volts still for half a second, longer than the wideband's delay, item 571).  Error = wideband / command x (1 + AFC + AFL), so without any trim, as right after a flash (items 379, 480).
Predicted for 20.19g = that x (curve of the logged file / curve of 20.19g) at the logged volts.  A pass = rows with less than a second between them."""
import csv,glob,os,re,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,files_19g
files_19g.put(M.ROMS); LOGS='/home/dean/personal/ae6l600l/logs/'; T=defs.load().get('MAF Sensor Scaling'); CUR={n:([float(x) for x in T.axes[0].read(M.ROMS[n])],[float(x) for x in (lambda v:v[0] if isinstance(v[0],(list,tuple)) else v)(T.read(M.ROMS[n]))]) for n in('20.19e','20.19f','20.19g first','20.19g')}
def air(n,v):
    X,Y=CUR[n]; i=next((k for k in range(len(X)-1) if X[k+1]>=v),len(X)-2); return Y[i]+(Y[i+1]-Y[i])*(v-X[i])/(X[i+1]-X[i])
K=('time','RPM','Accelerator','ECT','wbo2','FFB','MAF(V)','AFC','AFL','IAT')
def one(f):
    n=re.search(r'20\.19[ef]',os.path.dirname(f)).group(); o=defaultdict(list); h=[]; last={}
    with open(f,errors='replace') as q:
        rd=csv.reader(q); hd=next(rd); ix=[hd.index(k) for k in K]
        for r in rd:
            try: x=[float(r[i]) for i in ix]
            except (ValueError,IndexError): h=[]; continue
            if h and not 0<x[0]-h[-1][0]<.2: h=[]
            h=(h+[x])[-14:]
            if len(h)<14 or x[3]<160 or x[2]<3 or x[5]>=14.3 or not 2.55<x[6]<3.75: continue
            if max(y[5] for y in h)-min(y[5] for y in h)>.35 or max(y[6] for y in h)-min(y[6] for y in h)>.08: continue
            b=round(x[6]*10)/10; e=x[4]/x[5]*(1+(x[7]+x[8])/100); o[b].append((e,e*air(n,x[6])/air('20.19g',x[6]),x[0]-last.get(b,-9)>1,x[5])); last[b]=x[0]
    return n,dict(o)
if __name__=='__main__':
    F=[f for w in('12-9 20.19e/*day*.csv','11-2[48] 20.19e/*.csv','12-31 20.19f/*.csv') for f in glob.glob(LOGS+w) if not re.match(r'log\d',os.path.basename(f))]; day=[f for f in F if 'day' in os.path.basename(f)]; F=[f for f in F if f in day or not any(os.path.dirname(f)==os.path.dirname(d) for d in day)]
    with Pool(6) as p: R=p.map(one,F,1)
    G=defaultdict(list); [G[n,b].extend(v) for n,o in R for b,v in o.items()]; av=lambda L,i:100*(sum(x[i] for x in L)/len(L)-1)
    print('files:',[os.path.relpath(f,LOGS) for f in F]); print('airflow curve, g/s: volts | 20.19e 20.19f 20.19g | g against f % | both g files alike:',CUR['20.19g']==CUR['20.19g first'])
    for v in(2.7,2.8,2.9,3.,3.1,3.2,3.3,3.4,3.5,3.6,3.7): print('   %.1f | %.1f %.1f %.1f | %+.1f'%(v,*[air(n,v) for n in('20.19e','20.19f','20.19g')],100*(air('20.19g',v)/air('20.19f',v)-1)))
    print('open loop error without trims, %, minus = rich | volts | 20.19f: rows, passes, as logged > with the curve of 20.19g | 20.19e: the same (its load compensation is the old one)')
    for v in(2.6,2.7,2.8,2.9,3.,3.1,3.2,3.3,3.4,3.5,3.6,3.7): print('   %.1f |'%v,' | '.join('%5d %3d %+5.1f > %+5.1f'%(len(L),sum(x[2] for x in L),av(L,0),av(L,1)) if len(L)>=20 else '  too few' for L in(G['20.19f',v],G['20.19e',v])))
