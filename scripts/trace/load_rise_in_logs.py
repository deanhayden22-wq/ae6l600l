#!/usr/bin/env python3
"""Row 373, the logs: fast rises of manifold pressure (MAP up 3 psi or more within 0.5 s) in 20.19 to 20.19e, warm and half warm.  Leanest and richest wideband reading in the 2 s after the start, and the richest command in the first second.  (An error against the command is useless here: the command jumps at once, the sensor follows later.)  Only rises with 13 to 16.5 on the wideband for 1 s before: after a fuel cut or a shift the sensor still sees air.  Needs the raw logs."""
import csv,glob,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); LAG=.25
def rd(f):
    v=re.search(r'20\.19[a-e]?',f); L=[]; out=[]
    if not v: return out
    for r in csv.DictReader(open(f,errors='replace')):
        try: L.append([float(r[k]) for k in('time','wbo2','FFB','AFC','AFL','RPM','ECT','MAP','Throttle','Accelerator','IPW')])
        except Exception: pass
    i=0
    while i<len(L)-60:
        t=L[i][0]; j=i
        while j<len(L)-1 and L[j][0]<t+.5: j+=1
        if L[j][7]-L[i][7]>=3 and all(13<x[1]<16.5 and 8<x[2]<16.5 for x in L[max(0,i-40):j] if t-1<=x[0]<=t+.1) and i>10 and L[i][5]>1400 and 0<L[j][0]-t<.8:
            w=[x[1] for x in L[i:i+120] if t<x[0]<t+2+LAG and 8<x[1]<22.5]; c=[x[2] for x in L[i:i+120] if t<=x[0]<t+1 and 8<x[2]<20]
            if len(w)>8 and c: out.append((v.group(),L[i][6],L[j][7]-L[i][7],max(w),min(w),min(c),min(x[10] for x in L[max(0,i-40):i+40] if t-1<=x[0]<t+1)>.5,min(x[10] for x in L[max(0,i-40):i+40] if t-1<=x[0]<t+1)))
            while i<len(L)-60 and L[i][0]<t+3: i+=1
        i+=1
    return out
if __name__=='__main__':
    F=glob.glob('/home/dean/personal/ae6l600l/logs/*20.19*/**/log0*.csv',recursive=True)
    with Pool(10) as p: E=[x for l in p.map(rd,F,1) for x in l]
    m=lambda v:sorted(v)[len(v)//2] if v else float('nan')
    line=lambda q:'%4d | %5.1f %5.1f %5.1f | %d %%, %d %%'%(len(q),m([x[3] for x in q]),m([x[4] for x in q]),m([x[5] for x in q]),100*sum(x[3]>16.5 for x in q)/len(q),100*sum(x[3]>18 for x in q)/len(q))
    print('Fuel never cut from 1 s before to 1 s after the start:\ncoolant F, rise psi in 0.5 s | rises | middle of: leanest AFR, richest AFR, richest command | rises that read over 16.5, over 18')
    for a,b in((100,170),(170,185),(185,230)):
        for c,d in((3,4),(4,5),(5,30)):
            q=[x for x in E if x[6] and a<=x[1]<b and c<=x[2]<d]
            if len(q)>4: print('   %d-%d, %d-%d |'%(a,b,c,d),line(q))
    for n,g in (('fuel never cut',1),('fuel cut within 1 s (pulse 0)',0)):
        for c,d in((3,4),(4,5),(5,30)):
            q=[x for x in E if x[1]>=170 and c<=x[2]<d and x[6]==g]
            if len(q)>4: print('   warm, %-30s %d-%d |'%(n,c,d),line(q),'| shortest pulse %.2f ms'%m([x[7] for x in q]))
    for v in sorted({x[0] for x in E}):
        q=[x for x in E if x[0]==v and x[1]>=170 and x[6]]
        if len(q)>4: print('   warm, fuel never cut, %-6s |'%v,line(q))
