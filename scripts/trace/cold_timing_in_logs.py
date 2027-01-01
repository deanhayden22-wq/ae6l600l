#!/usr/bin/env python3
"""Item 486: logged timing with a cold engine against the same rpm and load cell warm, 20.19c/e raw logs (not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); W={}; C=[]
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    prev=None; t0=air=e0=None; h=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,n,e,tm,m,i,fb,fl,iam,v,a=[float(r[k]) for k in('time','RPM','ECT','Timing','MAF','IAT','FBKC','FLKC','IAM','MPH','Accelerator')]
        except Exception: continue
        if prev and (t<prev[0] or t-prev[0]>2): t0=None; h=[]
        if prev and prev[1]<350<=n: t0,e0,air=t,(e-32)/1.8,0.
        if t0 is not None and prev: air+=m*max(0,min(1,t-prev[0]))
        prev=(t,n); h=(h+[n])[-20:]
        if (t,n,m,e) in seen or n<1200 or len(h)<20 or abs(h[0]-n)>120 or v<4 or a<1.5: continue
        seen.add((t,n,m,e)); l=60*m/n; c=(e-32)/1.8; cell=(int(n//200),int(l/.1)); y=tm-fb-fl
        if .2<l<1.1 and iam>=1 and i<100:
            if c>75 and (t0 is None or t-t0>300): W.setdefault(cell,[]).append(y)
            elif c<62: C.append((cell,y,c,None if t0 is None else t-t0,air,e0))
def cts(c):      # "Timing Compensation Imm. Non-Cruise B (ECT)", tune
    X=[(0,7.03),(10,5.62),(20,3.87),(30,3.16),(40,2.11),(50,0),(99,0)]
    for (a,p),(b,q) in zip(X,X[1:]):
        if a<=c<=b: return p+(q-p)*(c-a)/(b-a)
    return 7.03
M={k:st.median(v) for k,v in W.items() if len(v)>50}
def show(n,F):
    d=[y-M[k]-cts(c) for k,y,c,t,a,e0 in C if k in M and F(t,a,e0)]
    print(n,'| samples',len(d),'| timing minus warm minus coolant table: median %.1f, quarters %.1f and %.1f'%(st.median(d),*[st.quantiles(d,n=4)[i] for i in(0,2)]) if len(d)>30 else '')
print('coolant under 62 C, moving, pedal down, steady rpm, load 0.2 to 1.1, knock terms taken off')
for a,b in((15,45),(45,80),(80,107),(115,160),(160,250),(250,900)): show(f'{a} to {b} s after the start',lambda t,q,e0:t is not None and a<=t<b and e0<62)
show('under 107 s and under 1280 g of air',lambda t,q,e0:t is not None and 15<t<107 and q<1280 and e0<62)
show('under 107 s but over 1500 g of air',lambda t,q,e0:t is not None and t<107 and q>1500 and e0<62)
