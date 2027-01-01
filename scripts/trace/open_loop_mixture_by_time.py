#!/usr/bin/env python3
"""Row 397: wideband against the commanded mixture in steady open loop, by quarter of an hour, in the long logs of 12-9; beside it the closed loop trims, and the injector time against the pulse the program should ask for.
Steady = 2 s with rpm within 80 and airflow within 12 %.  3000 to 3700 rpm, log load 0.85 to 1.25.  Wideband taken 6 rows later (item 571).  Needs the raw logs."""
import csv,glob,os,sys
from multiprocessing import Pool
LOGS=['/home/dean/personal/ae6l600l/logs/12-9 20.19e/log00%02d.csv'%i for i in(1,2,4,5,6,8,11)]; BIN=15
def one(f):
    L=[]; B={}
    for r in csv.DictReader(open(f)):
        try: L.append([float(r[k]) for k in('time','wbo2','AFR','FFB','AFC','AFL','RPM','MAF','IPW','IAT','ATM(psi)','ECT')])
        except ValueError: pass
    for i in range(50,len(L)-8,5):
        r=L[i]; w=L[i-50:i+1]; m=[x[7] for x in w]; n=[x[6] for x in w]
        if not 3000<=r[6]<=3700 or max(n)-min(n)>80 or max(m)-min(m)>.12*max(m) or not .5<r[3]<20: continue
        l=60*r[7]/r[6]; op=r[3]<14.3; k=(int((r[0]-L[0][0])/60//BIN),op)
        if op and not .85<=l<=1.25: continue
        if not op and not .6<=l<=.95: continue
        fuel=l*4916*14.7/r[3]/1000*(1+(r[4]+r[5])/100); q=B.setdefault(k,[0]*10); z=L[i+6]
        for j,v in enumerate((1,z[1]/r[3],z[2]/r[3],r[4]+r[5],l,r[8]-fuel,r[9],r[10],r[3],r[11])): q[j]+=v
    return f,B
if __name__=='__main__':
    with Pool(7) as p: Z=p.map(one,LOGS,1)
    print('log, minute | open loop: rows, wideband / command, front sensor / command, load, command | closed loop: rows, trims % | injector time over the plain pulse ms (open loop) | intake F, atmosphere psi')
    for f,B in Z:
        for k in sorted({k for k,_ in B}):
            a,c=B.get((k,True)),B.get((k,False))
            if not a or a[0]<40: continue
            g=lambda j:a[j]/a[0]; print('  %s %4d | %4d  %.3f  %.3f  %.2f  %.2f | %s | %.3f | %3.0f %.2f'%(os.path.basename(f)[3:7],k*BIN,a[0],g(1),g(2),g(4),g(8),'%4d  %+.1f'%(c[0],c[3]/c[0]) if c and c[0]>5 else '   -     -',g(5),g(6),g(7)))
