#!/usr/bin/env python3
"""Row 383: base fuel after a start from 20.19e at the coolant those two logs really had (71.6 F = 22 C and 93.2 F = 34 C) and at the 86 C their first rows show, against the logged FFB."""
import csv,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_after_start_fuel as A
LOGS=(('8-2 20.19c/log0008',192030.1,22),('12-9 20.19e/log0002',14411.9,34)); AT=(5,10,15,25)
def logged(f,t):
    L=[]
    for r in csv.DictReader(open('/home/dean/personal/ae6l600l/logs/'+f+'.csv',errors='replace')):
        try: L.append((float(r['time'])-t,float(r['FFB'])))
        except Exception: pass
    return [min(L,key=lambda x:abs(x[0]-s))[1] for s in AT]
if __name__=='__main__':
    with Pool(3) as p: Q={r[0][1]:r[1:] for r in p.map(A.run,[('20.19e',e) for e in(22,34,86)],1)}
    print('base fuel, AFR, at',*AT,'s after the start'); ok=[]
    for f,t,e in LOGS:
        l=logged(f,t); m=[Q[e][0][s][0] for s in AT]; h=[Q[86][0][s][0] for s in AT]; w=lambda x:' '.join('%5.1f'%v for v in x)
        print('   %-22s log %s | program at %d C %s | program at 86 C %s'%(f,w(l),e,w(m),w(h))); d=[sum(abs(a-b) for a,b in zip(l,x))/4 for x in(m,h)]; ok.append(d[0]<.7 and d[0]<d[1]); print('      mean distance to the log: %.2f at the real coolant, %.2f at 86 C'%tuple(d))
    ok.append(not any(x[1] for x in Q.values())); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
