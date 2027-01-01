#!/usr/bin/env python3
"""Item 487: how hot the coolant gets in the 20.19c/e raw logs, and timing above 90 C against 80 to 90 C in the same rpm and load cell (logs not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); W={}; H={}; top={}; n=0
def tab(c): X=[(90,0),(100,-2.11),(110,-3.87)]; return 0 if c<90 else next(p+(q-p)*(c-a)/(b-a) for (a,p),(b,q) in zip(X,X[1:]) if c<=b)
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    h=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rp,e,tm,m,i,fb,fl,iam,v=[float(r[k]) for k in('time','RPM','ECT','Timing','MAF','IAT','FBKC','FLKC','IAM','MPH')]
        except Exception: continue
        if (t,rp,m,e) in seen: continue
        seen.add((t,rp,m,e)); n+=1; c=(e-32)/1.8; b=int(c//2*2); top[b]=top.get(b,0)+1; h=(h+[rp])[-20:]
        l=60*m/rp if rp else 0
        if rp<1200 or l<.3 or iam<1 or v<4 or len(h)<20 or abs(h[0]-rp)>120: continue
        k=(int(rp//200),int(l/.1)); y=tm-fb-fl+(.39*max(0,(i-50)/10) if l>.6 else 0)
        if 78<=c<88: W.setdefault(k,[]).append(y)
        elif c>90.5: H.setdefault(int(c//2*2),[]).append((k,y,tab(c)))
print('samples',n,'| hottest coolant classes (C: samples)',{k:top[k] for k in sorted(top)[-8:]})
M={k:st.median(v) for k,v in W.items() if len(v)>50}
for b in sorted(H):
    d=[(y-M[k],t) for k,y,t in H[b] if k in M]
    if len(d)>50: print(f'coolant {b} to {b+2} C: samples {len(d)}, timing against 78 to 88 C: median {st.median(x for x,_ in d):.1f}, table {st.median(t for _,t in d):.1f}')
