#!/usr/bin/env python3
"""Item 485: idle after a start in the raw 20.19c/e logs, medians in 5 s bins, grouped by coolant at the start (F).  Raw logs are not in the repo; path in L."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); P=[]
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    R=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(r[k]) for k in('time','RPM','ECT','Timing','Throttle','AFC','FFB','MPH','CL/OL','Accelerator','MAF','wbo2')])
        except Exception: pass
        if len(R)>25*400: pass
    i=1
    while i<len(R):
        if R[i-1][1]<350<=R[i][1] and True:
            t0=R[i][0]; w=[x for x in R[i:i+25*100] if x[0]-t0<100]
            k=(round(t0,1),R[i][2])
            if k not in seen:
                seen.add(k); d={}
                for x in w:
                    if x[7]>1 or x[9]>1: break
                    s=int((x[0]-t0)//5); d.setdefault(s,[]).append(x)
                P.append((R[min(i+50,len(R)-1)][2],d))   # coolant 2 s later: the first rows can still show the drive before (item 569)
            i+=200
        i+=1
print(len(P),'starts')
for lo,hi in ((30,70),(70,110),(110,150),(150,185),(185,230)):
    Q=[d for e,d in P if lo<=e<hi]; print('start coolant F',lo,hi,'n',len(Q))
    for s in (0,1,2,3,4,6,9,12,16,19):
        q=[[st.median(y[j] for y in d[s]) for j in range(12)] for d in Q if s in d and len(d[s])>40]
        if len(q)>2: print('   ',s*5,'s n',len(q),'rpm',round(st.median(x[1] for x in q)),'timing',round(st.median(x[3] for x in q),1),'throttle',round(st.median(x[4] for x in q),2),'MAF',round(st.median(x[10] for x in q),2),'ect',round(st.median(x[2] for x in q)))
