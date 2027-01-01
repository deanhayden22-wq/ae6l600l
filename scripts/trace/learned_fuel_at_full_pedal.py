#!/usr/bin/env python3
"""Row 351: the learned fuel value (AFL) the ECU applies over 40 g/s in the 20.19c / 20.19e raw logs (not in the repo): what it is, how long each of the four airflow ranges is driven in closed loop, and whether it is right for boost.
Error = wideband (0.32 s later) against the command, calm stretches as in airflow_curve_in_logs.py; + = richer than asked.  Without AFL = the same with the applied AFL taken out."""
import csv,glob,os,statistics as st,sys
from collections import deque,defaultdict
from multiprocessing import Pool
KEY=('time','wbo2','FFB','AFC','AFL','RPM','MAF','IPW','ECT','CL/OL'); BR=(0,6,23,40,999); HI=(40,60,90,130,170,220,420)
def read(f):
    o=[]; T=[0.]*4; U=[0.]*4; A=defaultdict(list); w=deque(); last=-9; d=os.path.basename(os.path.dirname(f))[:12]; p=None
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=tuple(float(r[k]) for k in KEY)
        except Exception: continue
        dt=x[0]-p[0] if p else 0; p=x; i=next(i for i in range(4) if BR[i]<=x[6]<BR[i+1])
        if 0<dt<.3 and x[8]>=167 and x[2]>14.3 and x[7]>1.5 and abs(x[3])>.001: T[i]+=dt; U[:]=[u+dt*(x[6]>g) for u,g in zip(U,(45,50,60,70))]; A[i].append((x[3]+x[4],x[4]))
        if 0<dt<.3 and x[6]>40: A['ap'].append(x[4])
        if w and not 0<x[0]-w[-1][0]<.3: w.clear()
        w.append(x)
        while x[0]-w[0][0]>.96: w.popleft()
        if x[6]<40 or x[0]-w[0][0]<.88 or x[0]-last<.3 or x[8]<165 or min(y[7] for y in w)<1.5: continue
        v=[y for y in w if y[0]<=x[0]-.32]; F=[y[2] for y in v]; G=[y[6] for y in v]
        if st.mean(F)>14.3 or max(F)-min(F)>.3 or max(G)/min(G)>1.12 or max(abs(y[3]) for y in v)>.01: continue
        wb=st.mean(y[1] for y in w if y[0]>=x[0]-.16); last=x[0]
        if 9.5<wb<15.5: a=st.mean(y[4] for y in v); e=100*(st.mean(F)/wb-1); o.append((st.mean(G),e,100*((1+e/100)/(1+a/100)-1),a))
    return d,f,o,T,{k:(st.median(v) if k=='ap' else (st.median(a for a,_ in v),st.median(b for _,b in v))) for k,v in A.items() if len(v)>50},U
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(read,sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)),1)
    D=defaultdict(list); [D[z[0]].append(z) for z in Z]
    print('folder | closed loop minutes in 0-6, 6-23, 23-40, over 40 g/s | AFC+AFL, AFL in each (middle of the logs) | AFL applied over 40 g/s, first and last log')
    for d,v in D.items():
        m=lambda i,j:(lambda q:'%+.1f'%st.median(q) if q else '-')([z[4][i][j] for z in v if i in z[4]]); ap=[z[4]['ap'] for z in v if 'ap' in z[4]]
        print('   %-12s | %s | %s | %s'%(d,' '.join('%.0f'%(sum(z[3][i] for z in v)/60) for i in range(4)),' '.join('%s %s;'%(m(i,0),m(i,1)) for i in range(4)),'%+.1f %+.1f'%(ap[0],ap[-1]) if ap else '-'))
    print('closed loop over 45, 50, 60, 70 g/s, all logs: %s minutes of %.0f'%(' '.join('%.1f'%(sum(z[5][i] for z in Z)/60) for i in range(4)),sum(sum(z[3]) for z in Z)/60))
    print('boost, open loop: g/s | points | error as driven %, middle (middle half) | with AFL taken out | AFL applied there')
    for a,b in zip(HI,HI[1:]):
        v=[x for z in Z for x in z[2] if a<=x[0]<b]
        if len(v)<8: continue
        q=lambda j:(lambda s:'%+.1f (%+.1f %+.1f)'%(st.median(s),s[len(s)//4],s[3*len(s)//4]))(sorted(x[j] for x in v)); print('   %d-%d | %d | %s | %s | %s'%(a,b,len(v),q(1),q(2),q(3)))
