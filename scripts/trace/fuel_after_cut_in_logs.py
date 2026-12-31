#!/usr/bin/env python3
"""Item 489: wideband in the seconds after every coasting fuel cut, 20.19c/e raw logs (not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); E=[]
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    R=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(r[k]) for k in('time','RPM','IPW','wbo2','AFC','FFB','Accelerator','MAF','ECT','Throttle','CL/OL','AFR')])
        except Exception: pass
    i=1
    while i<len(R)-100:
        if R[i-1][2]<=0.05<R[i][2] and R[i][1]>800:
            j=i-1
            while j>0 and R[j][2]<=.05: j-=1
            n=R[i][0]-R[j+1][0]; key=(R[i][0],R[i][1],R[i][7])
            if key not in seen and .3<n<200 and R[i][8]>165:
                seen.add(key); t0=R[i][0]; w=[x for x in R[i:i+100] if x[0]-t0<4]
                if all(x[2]>.05 for x in w) and w[-1][0]-t0>3.5: E.append((n,max(x[6] for x in w[:25])>2,w,t0,R[i][1]))
        i+=1
print('returns from a cut',len(E))
for name,c in(('pedal still up',lambda e:not e[1]),('pedal down',lambda e:e[1])):
    for a,b in((.3,1.5),(1.5,4),(4,200)):
        q=[e for e in E if c(e) and a<=e[0]<b]
        if len(q)<8: continue
        print(name,f'cut {a} to {b} s, events',len(q),'median rpm at return',round(st.median(e[4] for e in q)))
        for d in(0,.2,.4,.6,.8,1.,1.25,1.5,2.,2.5,3.,3.5):
            v=[next((x for x in e[2] if x[0]-e[3]>=d),None) for e in q]; v=[x for x in v if x]
            if len(v)>7: qq=st.quantiles([x[3] for x in v],n=4); print('   %.2f s'%d,'wideband',*[round(x,1) for x in qq],'| front O2 as AFR',round(st.median(x[11] for x in v),1),'AFC',round(st.median(x[4] for x in v),1),'commanded',round(st.median(x[5] for x in v),1),'IPW',round(st.median(x[2] for x in v),2),'closed %d%%'%(100*sum(x[10]==8 for x in v)/len(v)))
for a,b in((1.,1.5),(1.5,3.5)):
    v=[st.median(x[3] for x in e[2] if a<=x[0]-e[3]<b) for e in E]; print('wideband middle value from %.1f to %.1f s after the return: over 15.5 in %d of %d, under 13.0 in %d'%(a,b,sum(x>15.5 for x in v),len(v),sum(x<13. for x in v)))
