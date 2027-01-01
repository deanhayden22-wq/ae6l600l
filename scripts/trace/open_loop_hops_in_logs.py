#!/usr/bin/env python3
"""Item 491: hops between closed and open loop at steady speed in the 20.19c/e raw logs (logs not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); runs=[]; T={}; H=[]; FU=[0.,0.]
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    R=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: x={k:float(r[k]) for k in('time','RPM','MPH','Accelerator','MAF','CL/OL','FFB','AFC','wbo2','ECT','MAP','IPW')}
        except Exception: continue
        k=(x['time'],x['RPM'],x['MAF'],x['MAP'])
        if k in seen: continue
        seen.add(k); x['load']=60*x['MAF']/max(1,x['RPM']); R.append(x)
    n=50
    for i in range(n,len(R)-n):
        w=R[i-n:i+n:10]
        if R[i]['ECT']<170 or R[i]['MPH']<30 or R[i]['IPW']<.1 or R[i+n]['time']-R[i-n]['time']>5: continue
        if max(y['MPH'] for y in w)-min(y['MPH'] for y in w)>3 or max(y['RPM'] for y in w)-min(y['RPM'] for y in w)>150 or min(y['Accelerator'] for y in w)<2: continue
        b=round(R[i]['load']*10)/10; t=T.setdefault(b,[0,0,[],[],0]); op=R[i]['CL/OL']>9; t[0]+=1; t[1]+=op; t[2+op].append(R[i]['wbo2'])
        
        q=max(0.,R[i]['IPW']-.8)*R[i]['RPM']; FU[0]+=q; FU[1]+=q*max(0.,1-R[i]['FFB']/14.5) if op else 0.     # .8 ms dead time
        if op and R[i-1]['CL/OL']==8: t[4]+=1; H.append((f,i,R))
if __name__=='__main__':
    print('steady driving: samples',sum(t[0] for t in T.values()),'| load, seconds, % open loop, hops to open per minute, wideband middle closed, open')
    for b in sorted(T):
        t=T[b]
        if t[0]>250: print('  %.1f %6.0f %5.1f %5.2f'%(b,t[0]/25,100*t[1]/t[0],t[4]/(t[0]/1500)),*['%.2f'%st.median(v) if len(v)>20 else '-' for v in t[2:4]])
    d=[]; pre=[]; mid=[]; ld=[]; ffb=[]
    for f,i,R in H:
        j=next((j for j in range(i,min(i+500,len(R))) if R[j]['CL/OL']==8),None)
        if j: d.append(R[j]['time']-R[i]['time']); ld.append(max(y['load'] for y in R[i:j])); ffb.append(min(y['FFB'] for y in R[i:j])); mid.append(min(y['wbo2'] for y in R[i:j+15])); pre.append(R[i-3]['wbo2'])
    q=lambda v:[round(x,2) for x in st.quantiles(v,n=4)]
    print('hops',len(d),'| s in open loop',q(d),'| highest load',q(ld),'| richest command',q(ffb),'| wideband before',q(pre),'lowest in it',q(mid))
    print('by engine speed: rpm, hops, middle load at the hop, middle mph')
    A={}
    for f,i,R in H: A.setdefault(int(R[i]['RPM']//250*250),[]).append((R[i]['load'],R[i]['MPH']))
    for b in sorted(A):
        if len(A[b])>25: print('  ',b,len(A[b]),'hops, load',[round(x,2) for x in st.quantiles([x[0] for x in A[b]],n=4)],'mph %.0f'%st.median(x[1] for x in A[b]))
    a=[]; 
    for f,i,R in H: a.append((max(y['load'] for y in R[i-25:i+25])-min(y['load'] for y in R[i-25:i+25]))/2)
    print('load moves by +-',q(a),'in the 2 s around a hop')
    tot=sum(t[0] for t in T.values()); op=sum(t[1] for t in T.values()); print('steady driving in open loop %.1f %%'%(100*op/tot))
    print('fuel in steady driving that is there because of the open loop enrichment: %.1f %%'%(100*FU[1]/FU[0]))
