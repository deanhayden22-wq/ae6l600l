#!/usr/bin/env python3
"""Row 311: steady closed-loop driving in the raw logs of 20.19c / 20.19e: separate wideband against the mixture the ECU asks for.  With closed loop active the ECU holds ITS sensor on that mixture, so the difference is
the difference between the two sensors (logs not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'
def drives():
    seen=set()
    for d in sorted({f.rsplit('/',1)[0] for f in glob.glob(L+'*20.19[ce]*/log0*.csv')}):
        o=[]
        for f in sorted(glob.glob(d+'/log0*.csv')):
            R=[]
            for r in csv.DictReader(open(f,errors='replace')):
                try: x=tuple(float(r[k]) for k in('time','RPM','MAF','wbo2','FFB','CL/OL','ECT','Throttle','IPW','AFC'))
                except Exception: continue
                if x[:3] in seen: continue
                seen.add(x[:3]); R.append(x)
            for i in range(75,len(R)-25,25):
                w=R[i-75:i+25]
                if w[-1][0]-w[0][0]>4.5 or any(y[5]!=8 or y[6]<175 or y[8]<.5 for y in w): continue
                m=[y[2] for y in w]; a=st.mean(m)
                if a<8 or max(m)-min(m)>.18*a or max(y[4] for y in w)-min(y[4] for y in w)>.12: continue
                o.append((a,st.mean(y[3] for y in w[25:])/st.mean(y[4] for y in w[:75])))
        yield d[len(L):],o
if __name__=='__main__':
    A=[]; print('drive | windows of 4 s | wideband / command: quarters')
    for d,o in drives():
        A+=o
        if len(o)>20: print('  ',d,'|',len(o),'|',*['%.3f'%q for q in st.quantiles([x[1] for x in o],n=4)])
    for lo,hi in((8,15),(15,25),(25,40),(40,80)):
        v=[x[1] for x in A if lo<=x[0]<hi]
        if len(v)>20: print('   %d to %d g/s'%(lo,hi),'|',len(v),'|',*['%.3f'%q for q in st.quantiles(v,n=4)])
