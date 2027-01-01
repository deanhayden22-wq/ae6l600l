#!/usr/bin/env python3
"""Row 398, log side: 12-9 log0005 before (2 to 40 min) and after (45 to 80 min) the stop at Concord: wideband over command by fuel flow.  A pump or filter that gives too little would get worse with flow.
1 s with rpm within 120 and airflow within 15 %, any gear, command under 14.3; wideband 6 rows later.  Flow = (injector time - 0.81 ms) x rpm x 2 x 9.42 cc/s... in l/h as the program counts it (item 324).  Needs the raw log."""
import csv
LOG='/home/dean/personal/ae6l600l/logs/12-9 20.19e/log0005.csv'; EDGE=(14,18,20,22,24,27,31,40,120)
if __name__=='__main__':
    L=[]; B={}
    for r in csv.DictReader(open(LOG)):
        try: L.append([float(r[k]) for k in('time','wbo2','FFB','RPM','MAF','IPW','AFC','AFL','MAP','ATM(psi)','MAF(V)')])
        except ValueError: pass
    for i in range(50,len(L)-8,5):
        r=L[i]; w=L[i-25:i+1]; n=[x[3] for x in w]; m=[x[4] for x in w]; t=(r[0]-L[0][0])/60; part='before' if 2<t<40 else 'after' if 45<t<80 else None
        if not part or r[3]<1500 or max(n)-min(n)>120 or max(m)-min(m)>.15*max(m) or not 5<r[2]<14.3: continue
        q=(r[5]-.81)/1000*r[3]/120*4*9.42*3.6; e=next((e for e in EDGE if q<e),None)
        if e: s=B.setdefault((part,e),[0]*6); z=L[i+6]; [s.__setitem__(j,s[j]+v) for j,v in enumerate((1,z[1]/r[2],r[3],60*r[4]/r[3],r[4],(r[8])/(60*r[4]/r[3])))]
    print('fuel flow up to l/h | before: rows, wideband / command, rpm, load, airflow g/s, MAP psi per load | after'); lo=0
    for e in EDGE:
        f=lambda p:'%4d %.3f %4.0f %.2f %3.0f %.2f'%(B[p,e][0],*[v/B[p,e][0] for v in B[p,e][1:]]) if B.get((p,e),[0])[0]>3 else '   -'
        print('  %3d | %-34s | %s'%(e,f('before'),f('after')))
