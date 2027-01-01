#!/usr/bin/env python3
"""Row 383: do the first rows of a log show values of the drive before?  For every raw log of 20.8 to 20.19e: coolant, intake air and outside pressure in the first row against 2 s later, and how long until the jump.  A jump = coolant by more than 10 F.  Needs the raw logs."""
import csv,glob,sys
from multiprocessing import Pool
def rd(f):
    L=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: L.append([float(r[k]) for k in('time','ECT','IAT','ATM(psi)','RPM','FFB')])
        except Exception: continue
        if L[-1][0]-L[0][0]>12: break
    if len(L)<20: return None
    b=min(L,key=lambda x:abs(x[0]-L[0][0]-2)); j=next((x[0]-L[0][0] for x in L if abs(x[1]-L[0][1])>10),None)
    at=lambda s:min(L,key=lambda x:abs(x[0]-L[0][0]-s))
    return f.split('/logs/')[1],L[0],b,j if j is not None and j<2 else None,at(5)[5],at(10)[5]
if __name__=='__main__':
    F=sorted(set(glob.glob('/home/dean/personal/ae6l600l/logs/**/log0*.csv',recursive=True)))
    with Pool(10) as p: R=[x for x in p.map(rd,F,2) if x]
    J=[x for x in R if x[3] is not None]; print('%d logs read, %d with the coolant of an earlier drive in the first rows; the jump comes after %.2f to %.2f s'%(len(R),len(J),min(x[3] for x in J),max(x[3] for x in J)))
    print('log | coolant F first row, 2 s later | intake air F | outside psi | rpm in the first row | fuel command AFR 5 and 10 s later')
    for f,a,b,j,x,y in J: print('   %-48s | %3.0f %3.0f | %3.0f %3.0f | %.1f %.1f | %4.0f | %.1f %.1f'%(f[-48:],a[1],b[1],a[2],b[2],a[3],b[3],a[4],x,y))
    h=[x for x in J if x[1][1]>=174 and x[2][1]<150]; print('read as hot starts by their first row although cold: %d'%len(h)); q=[x for x in J if x[1][1]>=174 or x[2][1]>=174]
    ok=any('12-9 20.19e/log0002' in x[0] for x in h) and any('8-2 20.19c/log0008' in x[0] for x in h); print('Z1','PASS' if ok else 'FAIL','both starts of item 477 are among them'); print('ALL PASS 1' if ok else 'FAIL 1'); sys.exit(not ok)
