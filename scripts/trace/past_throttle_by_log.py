#!/usr/bin/env python3
"""Row 557, second part: air past the throttle (plate_or_bypass.py) log by log for the drives since November, with the total correction in closed loop and wideband minus command in open loop over load 0.85.   past_throttle_by_log.py"""
import collections,csv,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import leak_in_logs as K, drive_by_drive as D
from plate_or_bypass import BIN
# throttle % of 21 June to August in the middle of each airflow stretch (output of plate_or_bypass.py)
SUMMER=((4.,4.3),(5.25,5.5),(7.,6.7),(9.,8.6),(11.5,10.2),(14.5,12.2),(18.,13.7),(22.5,15.7),(27.5,17.3))
def air(x):
    i=next((i for i in range(len(SUMMER)-1) if SUMMER[i+1][1]>=x),len(SUMMER)-2); (a,b),(c,d)=SUMMER[i],SUMMER[i+1]; return a+(c-a)*(x-b)/(d-b)
def one(f):
    o=collections.defaultdict(list); cl_=[]; ol=[]; last=None; n=0
    for r in D.rows(f,('time','RPM','MAF','Throttle','MAP','ECT','IAT','AFC','AFL','CL/OL','wbo2','FFB')):
        if r is None: last=None; continue
        t,rpm,g,thr,mp,e,i,a,l,c,w,ffb=r; n+=1
        if last and 0<t-last[0]<.3 and abs(rpm-last[1])<40 and abs(mp-last[2])<.3 and abs(thr-last[3])<.5 and e>165 and rpm>600:
            if mp<8:
                x=g*((i+459.67)/536.67)**.5; k=next((j for j in range(len(BIN)-1) if BIN[j]<=x<BIN[j+1]),None)
                if k is not None: o[k].append(thr)
            if c==8 and 13<g<40: cl_.append(a+l)
            if c==10 and g*60/rpm>.85 and 9<w<20: ol.append(100*(w/ffb-1))
        last=(t,rpm,mp,thr)
    q=[SUMMER[j][0]-air(st.median(v)) for j,v in sorted(o.items()) if len(v)>50]; m=lambda v:st.median(v) if len(v)>50 else None
    return f,n,st.median(q) if len(q)>=4 else None,len(q),m(cl_),m(ol)
if __name__=='__main__':
    F=[f for d,x in K.files() if d.split(' ')[0] in('8-14','8-22','11-20','11-24','11-28','12-9','12-31') for f in sorted(x)]
    with Pool(4) as p:
        print('log | rows | air past the throttle g/s (stretches) | AFC + AFL 13 to 40 g/s % | wideband against FFB in open loop, load over 0.85, %')
        for f,n,q,k,a,b in p.imap(one,F,1): print('/'.join(f.split('/')[-2:]),'|',n,'| %s (%d) | %s | %s'%('%+.1f'%q if q is not None else '-',k,'%+.1f'%a if a is not None else '-','%+.1f'%b if b is not None else '-'))
