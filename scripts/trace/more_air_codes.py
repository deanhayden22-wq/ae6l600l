#!/usr/bin/env python3
"""Row 568: P0068 and P0101 with air past the throttle: 150 s of warm idle, airflow sensor reading the added air (behind the sensor, so engine and sensor agree).  Codes of the setup itself off.   more_air_codes.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from idle_high_code import Clean
def one(x):
    c=Clean('20.19e',900.); c.run(16000); c.leak=x; t0=c.t; c.run(150000); n=c.now(); return x,n['rpm'],n['thr'],n['maf'],sorted({(q,round((t-t0)/1000)) for t,q in c.said(0) if t>=t0})[:8]
if __name__=='__main__':
    with Pool(3) as p:
        print('g/s | rpm, throttle %, airflow | codes at s')
        for r in p.imap(one,(1.5,3.,6.,10.),1): print(*r[:4],'|',r[4] or 'none',flush=True)
