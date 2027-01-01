#!/usr/bin/env python3
"""Row 355: 34 to 60 g/s in the 20.19c / 20.19e raw logs (not in the repo), calm stretches of 1.2 s only, closed and open loop apart: trims, and the wideband against the command and against 14.7, by load."""
import csv,glob,statistics as st
from collections import defaultdict,deque
from multiprocessing import Pool
K=('time','wbo2','FFB','AFC','AFL','RPM','MAF','IPW','ECT','CL/OL')
def rd(f):
    o=[];w=deque();last=-9
    for q in csv.DictReader(open(f,errors='replace')):
        try: x=tuple(float(q[k]) for k in K)
        except: continue
        if w and not 0<x[0]-w[-1][0]<.3: w.clear()
        w.append(x)
        while x[0]-w[0][0]>1.3: w.popleft()
        if x[0]-w[0][0]<1.2 or x[0]-last<.5 or x[8]<165 or not 34<x[6]<60: continue
        v=[y for y in w if y[0]<=x[0]-.32]
        if max(y[6] for y in v)/min(y[6] for y in v)>1.15 or len({y[9] for y in w})>1: continue
        last=x[0]; wb=st.mean(y[1] for y in w if y[0]>=x[0]-.5); cl=x[9]==8; L=st.mean(y[6]*60/y[5] for y in v)
        o.append((cl,round(L,1),100*(st.mean(y[2] for y in v)/wb-1),100*(14.7/wb-1),st.mean(y[3]+y[4] for y in v),st.mean(y[4] for y in v), '12-9' in f))
    return o
if __name__=='__main__':
    with Pool(8) as p: A=[x for v in p.map(rd,glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)) for x in v]
    for tr in(True,False):
      for cl in(True,False):
        D=defaultdict(list); [D[x[1]].append(x) for x in A if x[0]==cl and x[6]==tr]
        print('12-9' if tr else 'other','CLOSED' if cl else 'OPEN','load: n, wideband richer than logged command %, richer than 14.7 %, AFC+AFL, AFL'); [print('   ',l,len(v),*['%.1f'%st.median(x[i] for x in v) for i in(2,3,4,5)]) for l,v in sorted(D.items()) if len(v)>20]
