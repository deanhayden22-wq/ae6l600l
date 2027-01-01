#!/usr/bin/env python3
"""Row 335: runs of knock in the 20.19c / 20.19e raw logs (not in the repo): every FBKC step down, the time to the next one in half turns of the crank, and every change of FLKC in the log of 8-14."""
import csv,glob,os,sys
from collections import Counter
from multiprocessing import Pool
K=('time','RPM','FBKC','FLKC','MAF','IAT','MPH','Accelerator')
def read(f):
    R=[]; 
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=tuple(float(r[k]) for k in K)
        except Exception: continue
        if R and x[0]<=R[-1][0]: continue
        R.append(x)
    runs=[]; fl=[]; last=None
    for a,b in zip(R,R[1:]):
        if b[0]-a[0]>.3: last=None; continue
        d=round(b[2]-a[2],2)
        if d<-.5:
            n=round(-d/1.4); new=last is None or b[0]-last>.6
            if new: runs.append([os.path.relpath(f,'/home/dean/personal/ae6l600l/logs')[:22],b[0],b[1],60*b[4]/b[1],b[5],[],0.]); gap=0
            else: gap=(b[0]-last)*b[1]/30
            runs[-1][5].append((round(gap,1),n)); runs[-1][6]=b[2]; last=b[0]
        if abs(b[3]-a[3])>.1 and '8-14' in f: fl.append((os.path.basename(f),round(b[0],2),b[1],round(60*b[4]/b[1],2),a[3],b[3],b[2]))
    return runs,fl,sum(min(.3,b[0]-a[0]) for a,b in zip(R,R[1:]))/3600
if __name__=='__main__':
    F=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True))
    with Pool(8) as p: Z=p.map(read,F,1)
    A=[r for z in Z for r in z[0]]; print('%d events (knocks less than 0.6 s apart are one event) in %.1f hours'%(len(A),sum(z[2] for z in Z)))
    c=Counter(sum(n for _,n in r[5]) for r in A); print('knocks in one event: events',dict(sorted(c.items())))
    print('events with more than one knock: log, s, rpm, load, intake F | (half turns since the last step, knocks in this row) | FBKC')
    for r in A:
        if sum(n for _,n in r[5])>1: print('  ',r[0],'%.2f %.0f %.2f %.0f |'%tuple(r[1:5]),*r[5],'| %.2f'%r[6])
    print('FLKC in the logs of 8-14: file, s, rpm, load, from, to, FBKC')
    for z in Z:
        for x in z[1]: print('  ',*x)
