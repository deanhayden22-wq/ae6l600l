#!/usr/bin/env python3
"""Item 495: throttle stabs at part load in the 20.19c/e raw logs: wideband against command around the stab (logs not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); E=[]
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    R=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=dict(zip(('t','rpm','ped','thr','maf','wb','ffb','afc','afl','cl','ipw','ect','fbkc','mph'),[float(r[k]) for k in('time','RPM','Accelerator','Throttle','MAF','wbo2','FFB','AFC','AFL','CL/OL','IPW','ECT','FBKC','MPH')]))
        except Exception: continue
        k=(x['t'],x['rpm'],x['maf'],x['ipw'])
        if k in seen: continue
        seen.add(k); x['load']=60*x['maf']/max(1,x['rpm']); R.append(x)
    i=30
    while i<len(R)-60:
        a,b=R[i],R[i+8]
        if b['thr']-a['thr']>8 and a['ect']>170 and a['mph']>10 and R[i+60]['t']-R[i-30]['t']<4.5 and all(y['ipw']>.3 for y in R[i-30:i+60]) and all(y['cl']==8 for y in R[i-10:i+40]) and max(y['load'] for y in R[i:i+50])<1.5 and max(abs(y['thr']-a['thr']) for y in R[i-12:i])<2:
            E.append((f,i,R)); i+=60
        else: i+=1
if __name__=='__main__':
    print('stabs (throttle up by over 8 % in 0.32 s, closed loop, load under 1.5):',len(E)); print('s from the start of the stab | wideband quarters | command | AFC | load')
    for d in range(-10,51,4):
        v=[(R[i+d]['wb'],R[i+d]['ffb'],R[i+d]['afc'],R[i+d]['load']) for f,i,R in E]; print('  %.2f'%(d*.04),[round(x,2) for x in st.quantiles([x[0] for x in v],n=4)],*['%.2f'%st.median(x[j] for x in v) for j in(1,2,3)])
    p=[max(R[i+d]['wb'] for d in range(5,30)) for f,i,R in E]; q=[min(R[i+d]['wb'] for d in range(5,30)) for f,i,R in E]
    print('leanest reading 0.2 to 1.2 s after: quarters',[round(x,2) for x in st.quantiles(p,n=4)],'over 16:',sum(x>16 for x in p),'| richest',[round(x,2) for x in st.quantiles(q,n=4)],'under 13:',sum(x<13 for x in q))
