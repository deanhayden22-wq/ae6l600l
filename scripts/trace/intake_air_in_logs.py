#!/usr/bin/env python3
"""Row 294, log side: timing against intake air temperature at the same rpm and load, heat soak after stands, intake air at the start of real pulls (20.19c, 20.19e).  Not a check: the raw logs are not in git."""
import csv,glob,statistics as st,math
L=__import__('os').path.expanduser('~/personal/ae6l600l/logs/'); seen=set(); P=[]; hot=[]
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    rows=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: r['load']=60*float(r['MAF'])/max(1,float(r['RPM'])); rows.append([float(r[k]) for k in('time','RPM','load','Timing','IAT','MAF','Accelerator','MPH','FBKC','FLKC','IAM','ECT','Trgt_Boost','wgdc','FFB','ATM(psi)')])
        except Exception: pass
    if len(rows)<200: continue
    k=tuple(rows[150][:6]); 
    if k in seen: continue
    seen.add(k); e='20.19e' in f
    for i in range(3,len(rows)-3,3):
        x=rows[i]
        if x[8]==0 and x[9]==0 and x[10]==1 and x[11]>165 and x[2]>.5 and x[1]>1500 and abs(rows[i+3][1]-rows[i-3][1])<60 and abs(rows[i+3][2]-rows[i-3][2])<.06: P.append((e,round(x[1]/200),round(x[2]/.1),x[4],x[3]))
    # heat soak: stands
    s=None
    for x in rows:
        if x[7]<1 and x[1]>400:
            if s is None: s=(x[0],x[4])
            last=x
        else:
            if s and x[0]-s[0]>60: hot.append((f[-28:-4],round(x[0]-s[0]),s[1],last[4],x[0],f))
            s=None
print(len(P)); G={}
for e,a,b,i,t in P: G.setdefault((e,a,b),[]).append((i,t))
B={}
for k,v in G.items():
    if len(v)<8: continue
    mi=st.mean(q[0] for q in v); mt=st.mean(q[1] for q in v)
    for i,t in v: B.setdefault(k[0],[]).append((i-mi,t-mt))
for e,v in B.items(): print('20.19e' if e else '20.19c','n',len(v),'slope deg per 10 F',round(10*sum(a*b for a,b in v)/sum(a*a for a,_ in v),2),'IAT spread',round(st.pstdev(a for a,_ in v),1))
print('IAT all samples pct',[round(sorted(p[3] for p in P)[int(q*(len(P)-1))]) for q in (0,.1,.5,.9,1)])
hot.sort(key=lambda h:h[3]-h[2],reverse=True); print(len(hot)); [print(h[:4]) for h in hot[:12]]
print('--- after stands of more than 2 min that ended over 100 F: IAT 0,30,60,120,180,300 s after rolling')
D={}
for h in hot:
    if h[1]<120 or h[3]<100: continue
    f=h[5]; R=[(float(r['time']),float(r['IAT']),float(r['MPH'])) for r in csv.DictReader(open(f,errors='replace')) if r['IAT'] and r['MPH']]
    print('  ',h[0],h[1],'s stand',[next((round(x[1]) for x in R if x[0]>=h[4]+q),None) for q in (0,30,60,120,180,300)],'mean mph first 2 min',round(st.mean(x[2] for x in R if h[4]<=x[0]<=h[4]+120)))
W=[]; seen=set()
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    run=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=[float(r[k]) for k in('time','Accelerator','RPM','IAT','Trgt_Boost')]
        except Exception: continue
        if x[4]>12 and x[2]>2500: run.append(x)
        else:
            if len(run)>25 and (round(run[0][2]),run[0][3],run[0][0]) not in seen: seen.add((round(run[0][2]),run[0][3],run[0][0])); W.append((run[0][3],run[-1][3]))
            run=[]
a=sorted(w[0] for w in W); print('pulls',len(a),'IAT at start F: min, 10%, median, 90%, max',[round(a[int(q*(len(a)-1))]) for q in (0,.1,.5,.9,1)],'change in the pull, median',st.median(w[1]-w[0] for w in W))
