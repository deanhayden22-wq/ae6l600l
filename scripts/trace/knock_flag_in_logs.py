#!/usr/bin/env python3
"""Row 346: the knock flag [81BA] in the 20.19c / 20.19e raw logs (not in the repo) against the steps of FBKC and FLKC: how many knocks that lowered timing have a row with the flag at 1, and where is the flag 1 without any step."""
import csv,glob,os,random,statistics as st
from multiprocessing import Pool
K=('time','RPM','FBKC','FLKC','MAF','KNOCK_FLAG','IPW','Throttle','IAM')
def read(f):
    R=[]
    for no,r in enumerate(csv.DictReader(open(f,errors='replace'))):
        try: x=tuple(float(r[k]) for k in K)+(no,)
        except Exception: continue
        if R and x[0]<=R[-1][0]: continue
        R.append(x)
    steps=[]; flags=[]; T={}; dts=[]; M={}; cut=mv=-99.
    RB=(600,1050,1600,2200,2800,3400,4200,7000); LB=(0,.25,.35,.5,.7,.9,1.1,1.5,2.,4.5); band=lambda B,x: next((j for j in range(len(B)-1) if B[j]<=x<B[j+1]),None)
    for i in range(1,len(R)):
        a,b=R[i-1],R[i]; dt=b[0]-a[0]
        if dt>.3: continue
        dts.append(dt); load=60*b[4]/max(300,b[1]); z=zone(b[1],load); T[z]=T.get(z,0)+dt; k=(band(RB,b[1]),band(LB,load)); M[k]=M.get(k,0)+dt
        if b[6]<.9: cut=b[0]
        if abs(b[7]-R[max(0,i-12)][7])>3: mv=b[0]
        down=(a[2]-b[2]>1) or (a[3]>-.01 and abs(b[3]+1)<.03 and load>1.2)
        if down: n=max(1,round((a[2]-b[2])/1.4)); steps.append((z,b[1],load,n,any(R[j][5]==1 for j in(i-1,i)),dt,any(R[j][5]==1 for j in range(max(0,i-4),min(len(R),i+5)))))
        if b[5]==1:
            near=any((R[j-1][2]-R[j][2]>1) or (R[j-1][3]>-.01 and abs(R[j][3]+1)<.03) for j in range(max(1,i-2),min(len(R),i+4)))
            flags.append((z,b[1],load,near,round(min(99,b[0]-cut),1),round(min(99,b[0]-mv),1),os.path.basename(os.path.dirname(f))[:7]+' '+os.path.basename(f)[:7],round(b[0],2),b[8],b[9]))
    return steps,flags,T,st.median(dts) if dts else 0,len(R),sum(1 for r in R if r[5] not in(0,1)),M
def spots():
    """(log, row number of the flagged row, its time, 1 if timing stepped) for every flag at load 0.9 and more, 1050 to 6100 rpm"""
    F=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True))
    with Pool(8) as p: Z=p.map(read,F,1)
    return [(f,g[9],g[7],int(g[3])) for f,z in zip(F,Z) for g in z[1] if g[0]=='FBKC / FLKC answer']
def zone(r,l): return 'over 6100 rpm' if r>6100 else 'under 1050 rpm' if r<1050 else 'load under 0.9' if l<.9 else 'FBKC / FLKC answer'
if __name__=='__main__':
    F=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True))
    with Pool(8) as p: Z=p.map(read,F,1)
    S=[s for z in Z for s in z[0]]; G=[g for z in Z for g in z[1]]; T={}
    for z in Z:
        for k,v in z[2].items(): T[k]=T.get(k,0)+v
    print('%d logs, %d rows, %.1f h, one row every %.0f ms (median of logs %.0f to %.0f), rows with a flag other than 0 or 1: %d'%(len(F),sum(z[4] for z in Z),sum(T.values())/3600,1000*st.median(z[3] for z in Z),1000*min(z[3] for z in Z),1000*max(z[3] for z in Z),sum(z[5] for z in Z)))
    print('steps down of FBKC (-1.4) or FLKC (-1.0): %d rows, %d knocks; with the flag at 1 in the row or the one before: %d; within 4 rows: %d'%(len(S),sum(s[3] for s in S),sum(s[4] for s in S),sum(s[6] for s in S)))
    print('expected if the flag stands for one firing (30000/rpm ms): %.1f of %d'%(sum(min(1,s[3]*30/s[1]/s[5]) for s in S),len(S)))
    print('rows with the flag at 1: %d; near a step: %d'%(len(G),sum(g[3] for g in G)))
    print('where: hours | steps | rows with flag 1 | of these without a step near')
    for k in sorted(T): print('   %-20s %6.2f | %3d | %3d | %3d'%(k,T[k]/3600,sum(s[0]==k for s in S),sum(g[0]==k for g in G),sum(g[0]==k and not g[3] for g in G)))
    RB=(600,1050,1600,2200,2800,3400,4200,7000); LB=(0,.25,.35,.5,.7,.9,1.1,1.5,2.,4.5)
    band=lambda B,x: next((j for j in range(len(B)-1) if B[j]<=x<B[j+1]),None)
    M={}; N={}
    for z in Z:
        for k,v in z[6].items(): M[k]=M.get(k,0)+v
    for g in G: k=(band(RB,g[1]),band(LB,g[2])); N[k]=N.get(k,0)+g[1]/30*.04
    print('knocks per minute the detector must have flagged (each flagged row stands for 0.04 s x rpm / 30 firings); load across '+' '.join('%.2f-%.2f'%x for x in zip(LB,LB[1:])))
    for a in range(len(RB)-1): print('   %4d-%4d rpm '%(RB[a],RB[a+1]),' '.join('%9s'%('%.1f'%(60*N.get((a,j),0)/M[a,j]) if M.get((a,j),0)>60 else '-') for j in range(len(LB)-1)))
    print('all: %.0f knocks in %.1f h = one every %.0f s; at load 0.9 and more: %.0f in %.2f h'%(sum(N.values()),sum(M.values())/3600,sum(M.values())/sum(N.values()),sum(v for k,v in N.items() if k[1] is not None and k[1]>=5),sum(v for k,v in M.items() if k[1] is not None and k[1]>=5)/3600))
    print('flag 1 at load 0.9 and more from 1050 rpm without a step: log, s, rpm, load, s since a fuel cut, s since the plate closed or opened by 3 %, IAM')
    for g in [g for g in G if not g[3] and g[0]=='FBKC / FLKC answer']: print('   %s %.2f %.0f %.2f | %s | %s | %.2f'%(g[6],g[7],g[1],g[2],g[4],g[5],g[8]))
