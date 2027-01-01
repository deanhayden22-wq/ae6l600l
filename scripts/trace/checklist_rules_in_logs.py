#!/usr/bin/env python3
"""Row 391: rules of scripts/analysis/log_review_checklist.md tried on all 20.19c and 20.19e logs (raw 25 Hz files).
W  wbo2 against FFB with the wideband moved by 0 to 12 rows: which shift fits best, and how many 1 s 'divergence' windows (rule 5.5: spread over 1.0, throttle steady) does each give?
F  each fall of FLKC (rule 1.2: 'learned knock event'): was there a knock step of FBKC in the 3 s before, and did the cell of the learned table change?
S  share of FBKC steps within 1.5 s after a closed pedal; rows with a fall against rows with FBKC below 0 (rule 1.1)."""
import csv,glob,hashlib,statistics as st,sys
from multiprocessing import Pool
L='/home/dean/personal/ae6l600l/logs'; RX=(1600,2200,2800,3400,4000,4600)
LAGS=(0,3,4,5,6,8,10,12)
def one(k):
    rev,p=k; t=open(p,errors='replace').readlines(); h=hashlib.md5(''.join(t[1:200]).encode()).hexdigest(); R=[]
    for r in csv.DictReader(t):
        try: R.append([float(r[c]) for c in('time','RPM','MAF','Accelerator','FBKC','FLKC','wbo2','FFB','Throttle','CL/OL')])
        except (KeyError,ValueError,TypeError): pass
    err={g:[] for g in LAGS}; win={g:0 for g in LAGS}; n=len(R); steps=co=neg=fl=with_k=cell=both=0; size=[]; off=lk=-9.
    for i in range(13,n-13):
        a,b=R[i-1],R[i]
        if b[3]<1: off=b[0]
        neg+=b[4]<0
        if b[4]-a[4]<=-.5 and b[4]<0: steps+=1; co+=b[0]-off<=1.5; lk=b[0]
        if b[5]<a[5]-.1 and 0<b[0]-a[0]<.2 and b[1]>0 and a[1]>0:
            ld=(1.20,1.70,2.20,2.80) if rev=='20.19e' else (.75,1.1,1.5,2.0); c=lambda q:(sum(q[1]>=x for x in RX),sum(q[2]*60/q[1]>=x for x in ld)); fl+=1; size.append((round(a[5]-b[5],2),b[3]>1 and ld[0]<=b[2]*60/b[1])); w=b[0]-lk<3; z=len({c(R[j]) for j in range(i-8,i+3)})>1; with_k+=w; cell+=z; both+=(not w and not z)
        if b[2]>40 and b[3]>5 and b[6]<18 and abs(R[i+12][0]-b[0]-.48)<.1:
            for g in LAGS: err[g].append(abs(R[i+g][6]-b[7]))
    for i in range(0,n-40,25):
        W=R[i:i+25]
        if W[-1][0]-W[0][0]>1.2 or st.pstdev([q[8] for q in W])>=1 or min(q[3] for q in W)<1 or min(q[1] for q in W)<900: continue
        for g in LAGS: win[g]+=st.pstdev([R[i+j+g][6]-W[j][7] for j in range(25)])>1.0
    return h,{g:(sum(err[g]),len(err[g])) for g in LAGS},win,(steps,co,neg,fl,with_k,cell,both),size
if __name__=='__main__':
    F=[(v,p) for v in('20.19c','20.19e') for d in glob.glob(L+'/* '+v) for p in sorted(glob.glob(d+'/log0*.csv'))]
    with Pool(9) as p: Z=p.map(one,F,1)
    Z=list({z[0]:z for z in Z}.values()); print('%d logs, copies left out'%len(Z))
    for g in LAGS: s,n=(sum(z[1][g][k] for z in Z) for k in(0,1)); print('   wideband moved by %2d rows (%.2f s): average distance to FFB over 40 g/s %.3f AFR | 1 s windows of rule 5.5: %d'%(g,g*.04,s/n,sum(z[2][g] for z in Z)))
    q=[sum(z[3][i] for z in Z) for i in range(7)]
    print('   FBKC steps %d, of these %d within 1.5 s of a closed pedal; rows with FBKC under 0: %d'%(q[0],q[1],q[2]))
    from collections import Counter; C=Counter(x for z in Z for x in z[4]); print('   size of a fall of FLKC, (degrees, load over the first border): times -- ',', '.join('%s: %d'%(k,v) for k,v in sorted(C.items())))
    print('   falls of FLKC %d: %d with a knock step in the 3 s before, %d at a change of cell, %d with neither'%tuple(q[3:]))
