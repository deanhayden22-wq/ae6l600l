#!/usr/bin/env python3
"""Row 297, log side: the gear the ECU believes (speed per 1000 rpm against its thresholds, the rule of 0x023EB8) against the gear really engaged, in all 20.19c and 20.19e logs.  Not a check: the raw logs are not in git."""
import csv,glob,os,sys,statistics as st
L=(sys.argv[1] if len(sys.argv)>1 else os.path.expanduser('~/personal/ae6l600l/logs')).rstrip('/')+'/'
TUNE=(13.416,18.048,23.545,32.543,200.); STOCK=(12.78,19.65,27.15,35.95,200.)
REAL={1:116.3,2:63.2,3:51.6,4:38.4,5:24.6}                        # rpm per km/h, peaks of the histogram of these logs
def ecu(q,t=TUNE): return next((i+1 for i,x in enumerate(t) if q<=x),6)
def real(r): return next((g for g,x in REAL.items() if abs(r/x-1)<.025),0)
seen=set(); wrong={}; n={}; shifts={}; pull=[0,0,{}]; stockwrong={}
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    R=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(r[k]) for k in('time','RPM','MPH','Accelerator','Trgt_Boost')])
        except Exception: pass
    if len(R)<200 or tuple(R[150]) in seen: continue
    seen.add(tuple(R[150])); G=[]
    for t,rpm,mph,acc,tb in R:
        v=mph*1.609344; G.append((t,ecu(v/(rpm/1000)) if rpm>200 and v>3 else None,real(rpm/v) if v>5 and rpm>1000 else 0,acc,tb,rpm))
    # engaged: the same real gear for 0.5 s
    hold=[0]*len(G); i=0
    while i<len(G):
        j=i
        while j<len(G) and G[j][2]==G[i][2]: j+=1
        if G[i][2] and j-i>=12:
            for k in range(i,j): hold[k]=G[i][2]
        i=j
    for (t,e,_,acc,tb,rpm),h in zip(G,hold):
        if h:
            n[h]=n.get(h,0)+1
            if e!=h: wrong[h]=wrong.get(h,0)+1
            v=1000/REAL[h]; s=ecu(v,STOCK)
            if s!=h: stockwrong[h]=s
        if tb>12 and acc>10:
            pull[0]+=1
            if h and e!=h: pull[1]+=1
            if not h: pull[2][e]=pull[2].get(e,0)+1
    last=None
    for i,h in enumerate(hold):
        if h:
            if last and h!=hold[last] and G[i][0]-G[last][0]<2.5:
                a,b=hold[last],h; mid=[x[1] for x in G[last+1:i]]; other=sum(x not in(a,b) for x in mid)
                late=next((G[k][0]-G[i][0] for k in range(i,min(len(G),i+50)) if G[k][1]==b),9)
                shifts.setdefault((a,b),[]).append((G[i][0]-G[last][0],other*.04,late))
            last=i
print('samples with a gear engaged, and with a wrong believed gear:',{g:(n[g],wrong.get(g,0)) for g in sorted(n)})
print('with stock thresholds the ECU would read:',stockwrong)
print('samples with target boost over 12 psi:',pull[0],'wrong gear while engaged',pull[1],'between gears or slipping, believed gear',pull[2])
for k in sorted(shifts):
    s=shifts[k]
    if len(s)>=5: print(f'shift {k[0]}->{k[1]}: {len(s)} times, takes {st.median(x[0] for x in s):.2f} s, of which {st.median(x[1] for x in s):.2f} s (most {max(x[1] for x in s):.2f}) with a third gear believed; right gear at once after it: {sum(x[2]<=.04 for x in s)}')
print('distance of each gear to its thresholds, %:',{g:[round(100*(1000/REAL[g]/(TUNE[g-2] if g>1 else 1e-9)-1)) if g>1 else None,round(100*(TUNE[g-1]/(1000/REAL[g])-1)) if g<5 else None] for g in REAL})
