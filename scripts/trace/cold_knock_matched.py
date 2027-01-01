#!/usr/bin/env python3
"""Row 380, the logs of 20.19e only: knock steps (1 s apart) over load 0.8 in air under 41 F against 41 to 60 F, in the same cells of 500 rpm x 0.3 load x load rising or not.  Also by log, because steps come in bunches.  Needs the raw logs."""
import csv,glob,math,sys
def rd(f):
    L=[]; o={}; last=-9; h=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: L.append([float(r[k]) for k in('time','RPM','MAF','FBKC','FLKC','IAT','ECT')])
        except Exception: pass
    for a,b in zip(L,L[1:]):
        l=60*b[2]/b[1] if b[1]>600 else 0; h=[x for x in h if x[0]>=b[0]-.5]+[(b[0],l)]
        if not 0<b[0]-a[0]<.5 or l<.8 or b[1]<1500 or b[6]<160: continue
        g=0 if b[5]<41 else 1 if b[5]<60 else 2; k=(g,int(b[1]//500),int(l/.3),int(l-h[0][1]>.15)); q=o.setdefault(k,[0.,0]); q[0]+=(b[0]-a[0])/60
        if (b[3]<a[3]-.1 or b[4]<a[4]-.1) and b[0]-last>1: q[1]+=1; last=b[0]
    return o
def match(T,i,j):
    o=e=v=0.
    for k,(x,n) in T.items():
        z=T.get((j,*k[1:]))
        if k[0]==i and z and min(x,z[0])>=.03: s=(n+z[1])*x/(x+z[0]); o+=n; e+=s; v+=(n+z[1])*x*z[0]/(x+z[0])**2
    return o,e,(o-e)/math.sqrt(v) if v else 0.
if __name__=='__main__':
    T={}; B=[]
    for f in sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19e*/**/log0*.csv',recursive=True)):
        o=rd(f); c=[sum(v[i] for k,v in o.items() if k[0]==0) for i in(0,1)]
        if c[0]>.3: B.append((f.split('/logs/')[1],o,c))
        for k,v in o.items(): q=T.setdefault(k,[0.,0]); q[0]+=v[0]; q[1]+=v[1]
    print('warm engine; under 41 F against 41 to 60 F in the same cells: %d steps, %.1f if air made no difference, %.1f standard deviations'%match(T,0,1)); print('41 to 60 F against over 60 F: %d steps, %.1f, %.1f'%match(T,1,2)); print('logs with air under 41 F: minutes, steps'); [print('   %-50s %.1f %d'%(f[-50:],*c)) for f,o,c in B]
    w=max(B,key=lambda b:b[2][1]); U={}
    for f,o,c in B:
        if f!=w[0]: 
            for k,v in o.items():
                if k[0]==0: q=U.setdefault(k,[0.,0]); q[0]+=v[0]; q[1]+=v[1]
    for k,v in T.items():
        if k[0]==1: U[k]=v
    print('without the log with most steps: %d steps, %.1f, %.1f standard deviations'%match(U,0,1))
