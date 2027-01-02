#!/usr/bin/env python3
"""Row 564, second part: starts with a warm engine (coolant 150 F or more at the start) in the logs: idle speed over the target seconds after the start, closed pedal, standing.   start_settling_in_logs.py"""
import os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import leak_in_logs as K, drive_by_drive as D
def one(x):
    d,F=x; o=[]
    for f in F:
        t0=None; run=False
        for r in D.rows(f,('time','RPM','Throttle','Accelerator','ECT','MAF')):
            if r is None: continue
            t,rpm,thr,ped,e,g=r
            if rpm<400: run=False; stop=t; t0='off'; continue
            if t0=='off' and e>150: t0=t; q={}; o.append((d.split(' ')[0],round(e),q))
            elif t0=='off': t0=None
            if isinstance(t0,float):
                s=int(t-t0)
                if ped>1.5 or s>40: t0=None
                elif s in(5,10,20,30,40) and s not in q: q[s]=(round(rpm),round(thr,1),round(g,1))
    return [x for x in o if len(x[2])>1]
if __name__=='__main__':
    print('day | coolant F | seconds: rpm, throttle %, airflow g/s')
    with Pool(4) as p:
        for r in p.imap(one,K.files(),1):
            for d,e,q in r: print(d,'|',e,'|',' ; '.join('%d: %d %.1f %.1f'%(s,*v) for s,v in sorted(q.items())))
