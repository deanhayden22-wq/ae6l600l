#!/usr/bin/env python3
"""Row 376: knock steps (FBKC or FLKC down, 1 s apart) over load 1.2 in the logs of 20.19 to 20.19e: which drives, which cells, and is warm air worse at the SAME rpm, load and load rise?
Matched comparison: cells of 500 rpm x 0.3 load x (load rising more than 0.15 in 0.5 s or not); the cool group's rate per cell is laid over the warm group's minutes.  Needs the raw logs."""
import csv,glob,os,re,sys,math
from multiprocessing import Pool
BAND=((0,60),(60,80),(80,95),(95,110),(110,200))
def rd(f):
    v=re.search(r'20\.19[a-e]?',f); m={}; ev=[]
    if not v: return f,None,m,ev
    L=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: L.append([float(r[k]) for k in('time','RPM','MAF','FBKC','FLKC','IAT','Timing','ATM(psi)','MAP','wbo2','MPH','ECT')])
        except Exception: pass
    last=-9; h=[]
    for a,b in zip(L,L[1:]):
        dt=b[0]-a[0]; l=60*b[2]/b[1] if b[1]>600 else 0; h.append((b[0],l)); h=[x for x in h if x[0]>=b[0]-.5]
        if not(0<dt<.5) or l<1.2 or b[1]<1500: continue
        rise=int(l-h[0][1]>.15); i=next((n for n,(p,q) in enumerate(BAND) if p<=b[5]<q),None)
        if i is None: continue
        k=(i,int(b[1]//500),int(l/.3),rise); q=m.setdefault(k,[0.,0,0.]); q[0]+=dt/60; q[2]+=b[6]*dt/60
        if (b[3]<a[3]-.1 or b[4]<a[4]-.1) and b[0]-last>1: q[1]+=1; last=b[0]; ev.append((i,b[1],l,rise,b[6],b[3],b[5],b[9],b[10]))
    return f,v.group(),m,ev
if __name__=='__main__':
    F=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19*/**/log0*.csv',recursive=True))
    with Pool(10) as p: R=p.map(rd,F,1)
    T={}; D={}; V={}
    for f,v,m,ev in R:
        d='/'.join(f.split('/logs/')[1].split('/')[:-1])
        for (i,*c),(mi,n,tm) in m.items():
            for X,k in((T,(i,*c)),(D,(d,i)),(V,(v,i))): q=X.setdefault(k,[0.,0,0.]); q[0]+=mi; q[1]+=n; q[2]+=tm
    nm=lambda i:'%d-%d F'%BAND[i]
    print('rev, intake air | minutes over load 1.2, knock steps, a minute, mean timing'); [print('   %-7s %-9s | %5.1f %3d %5.1f %5.1f'%(v,nm(i),a,n,n/a,t/a)) for (v,i),(a,n,t) in sorted(V.items()) if a>.3]
    print('drives with 4 or more steps in 80 to 95 F:'); W=[(d,a,n) for (d,i),(a,n,t) in D.items() if i==2]; [print('   %-60s %4.1f min %3d steps'%(d[:60],a,n)) for d,a,n in sorted(W,key=lambda x:-x[2]) if n>3]; print('   other %d drives: %.1f min, %d steps'%(sum(n<4 for *_,n in W),sum(a for _,a,n in W if n<4),sum(n for *_,n in W if n<4)))
    print('matched: group | its minutes, its steps | steps expected at the rate of 60 to 80 F in the same cells (only cells both have 0.05 min) | ratio'); out={}
    for i in(0,2,3):
        s=[0.,0,0.,0.,0.]
        for k,(a,n,t) in T.items():
            if k[0]!=i: continue
            z=T.get((1,*k[1:]))
            if z and z[0]>=.05 and a>=.05: s[0]+=a; s[1]+=n; s[2]+=a*z[1]/z[0]; s[3]+=t; s[4]+=a*z[2]/z[0]
        out[i]=s; print('   %-9s | %5.1f %3d | %5.1f | %.2f | timing %.1f against %.1f'%(nm(i),s[0],s[1],s[2],s[1]/max(.01,s[2]),s[3]/max(.01,s[0]),s[4]/max(.01,s[0])))
    print('steps a minute by load and load rise | steady, rising')
    for j in range(4,11):
        r=[]
        for g in(0,1):
            q=[x for k,x in T.items() if k[2]==j and k[3]==g]; a=sum(x[0] for x in q); n=sum(x[1] for x in q); r.append('%5.1f min %3d steps %5.1f'%(a,n,n/a if a else 0))
        print('   load %.1f-%.1f |'%(j*.3,j*.3+.3),' | '.join(r))
    E=[e for *_,ev in R for e in ev if e[0]==2]; print('the %d steps at 80 to 95 F: rpm middle %.0f, load middle %.2f, load rising %d, FBKC -1.4 only %d, lower %d'%(len(E),sorted(e[1] for e in E)[len(E)//2],sorted(e[2] for e in E)[len(E)//2],sum(e[3] for e in E),sum(e[5]>=-1.5 for e in E),sum(e[5]<-1.5 for e in E)))
    hh={}
    for e in E: k=(int(e[1]//500)*500,round(int(e[2]/.3)*.3,1)); hh[k]=hh.get(k,0)+1
    print('   cells rpm, load: steps',sorted(hh.items(),key=lambda x:-x[1])[:10])
