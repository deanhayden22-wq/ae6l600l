#!/usr/bin/env python3
"""Row 319: how hot the intake sensor gets after a stop and how fast it cools, 20.19c / 20.19e raw logs (logs not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'
if __name__=='__main__':
    H={}; hot=[]; seen=set()
    for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
        R=[]
        for r in csv.DictReader(open(f,errors='replace')):
            try: R.append((float(r['time']),float(r['IAT']),float(r['MPH']),float(r['RPM']),float(r['ECT'])))
            except Exception: pass
        if not R or (R[0],len(R)) in seen: continue
        seen.add((R[0],len(R)))
        for x in R: H[int(x[1]//20*20)]=H.get(int(x[1]//20*20),0)+1
        i=max(range(len(R)),key=lambda k:R[k][1]); hot.append((R[i][1],f[len(L):],R[i],R))
    n=sum(H.values()); print('intake air F, share of rows:',{k:'%.1f %%'%(100*v/n) for k,v in sorted(H.items())})
    hot.sort(key=lambda x:-x[0]); print('hottest logs: F | file | mph, rpm, coolant then | F after 1, 2, 5 min')
    for h,f,x,R in hot[:10]:
        d=[next((y[1] for y in R if y[0]>=x[0]+m*60),None) for m in(1,2,5)]; print('  %.0f |'%h,f,'| %.0f %.0f %.0f |'%(x[2],x[3],x[4]),d)
