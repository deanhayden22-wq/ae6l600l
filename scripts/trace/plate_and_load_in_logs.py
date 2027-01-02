#!/usr/bin/env python3
"""Row 434, second part: what one more point of throttle plate is worth in load, 2100 to 3400 rpm, in the raw logs of 20.19c, e and f.  Warm, pedal over 25 %, plate steady within 2 points for a second.  Logged Throttle / 1.25 = plate as the program counts (item 572)."""
import csv,os,re,sys
from collections import defaultdict,deque
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import added_timing_zone_in_logs as Z
def one(f):
    o=defaultdict(list); q=deque()
    if not re.search(r'20\.19[cef]',f): return o
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd)
        try: ix=[hd.index(k) for k in('time','RPM','load','Accelerator','Throttle','ECT','mrp')]
        except ValueError: return o
        for r in rd:
            try: x=[float(r[i]) for i in ix]
            except (ValueError,IndexError): q.clear(); continue
            if q and not 0<x[0]-q[-1][0]<.3: q.clear()
            q.append(x)
            while q[-1][0]-q[0][0]>1.1: q.popleft()
            if x[0]-q[0][0]<.9 or x[5]<160 or x[3]<25 or not 2100<=x[1]<3400: continue
            p=[y[4]/1.25 for y in q]
            if max(p)-min(p)<2 and p[-1]>=25: o[int(x[1]//260)*260+130,int(p[-1]//5)*5].append((x[2],x[6]))
    return o
if __name__=='__main__':
    L=defaultdict(list)
    with Pool(9) as p:
        for o in p.imap_unordered(one,Z.files(),1): [L[k].extend(v) for k,v in o.items()]
    PL=sorted({k[1] for k in L}); print('load (boost psi) at a steady plate; rows in brackets; - = under 25 rows'); print('  rpm | plate',*['%15s'%('%d-%d'%(x,x+5)) for x in PL])
    for r in sorted({k[0] for k in L}): print('  %d |      '%r,*['%15s'%('%.2f %+.1f (%d)'%(sum(a for a,_ in v)/len(v),sum(b for _,b in v)/len(v),len(v)) if len(v:=L.get((r,x),[]))>=25 else '-') for x in PL])
