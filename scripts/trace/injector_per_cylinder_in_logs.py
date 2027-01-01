#!/usr/bin/env python3
"""Item 514: % open of all four injectors in the 20.19c/e raw logs, from the logged time of cylinder 1 (steps of 0.256 ms, about 1.2 % at 5600 rpm) and the four tables; dead time 0.8 ms.  Logs not in the repo."""
import csv,glob,os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_injector_time_per_cylinder import table
best=[]; n=m=big=0;seen=set()
for f in sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/log0*.csv')):
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,ipw,maf,ped=[float(r[k]) for k in('time','RPM','IPW','MAF','Accelerator')]
        except Exception: continue
        k=(t,rpm,ipw,maf)
        if k in seen or rpm<5000 or ped<80: continue
        seen.add(k); dead=.8; w=ipw-dead; x=w/(1+table('A',w,rpm)/100); d=[((x*(1+table(c,x,rpm)/100))+dead)*rpm/1200 for c in 'ABCD']
        n+=1; m+=max(d[1:])>=100; big+=ipw*rpm/1200>=100; best.append((max(d[1:]),*d,rpm,60*maf/rpm,f.split('/')[-2],t))
best.sort(reverse=True); print(n,'rows; logged >=100:',big,'; widest of 2-4 >=100:',m); [print(*[round(y,1) if isinstance(y,float) else y for y in b]) for b in best[:8]]
