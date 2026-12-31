#!/usr/bin/env python3
"""Item 493: wideband against commanded mixture by injector duty at full pedal in the 20.19c/e raw logs (logs not in the repo; path in L).  Duty = logged pulse with dead time x rpm / 1200."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); B={}
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    R=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=[float(r[k]) for k in('time','RPM','IPW','MAF','Trgt_Boost','Accelerator','wbo2','FFB','AFL','AFC')]
        except Exception: continue
        k=tuple(x[:4])
        if k in seen: continue
        seen.add(k); R.append(x)
    for i in range(20,len(R)-12):
        a=R[i]
        if a[4]<12 or a[5]<50 or a[1]<4000 or any(y[5]<50 or y[4]<12 for y in R[i-10:i+9]): continue
        w=[y for y in R[i:i+12] if .2<=y[0]-a[0]<=.3]          # the wideband shows it 0.2 to 0.3 s later (item 479)
        if w: d=a[2]*a[1]/1200; B.setdefault(min(100,int(d//10*10)),[]).append((w[0][6]/a[7],w[0][6],a[7],a[1],60*a[3]/a[1],d))
if __name__=='__main__':
    print('duty from %, samples | wideband / command: quarters | wideband, command, rpm, load middle values, highest duty')
    for b in sorted(B):
        v=B[b]
        if len(v)>10: print('  ',b,len(v),'|',[round(x,3) for x in st.quantiles([x[0] for x in v],n=4)],'|',*['%.2f'%st.median(x[j] for x in v) for j in(1,2,3,4)],'%.0f'%max(x[5] for x in v))
