#!/usr/bin/env python3
"""Row 542: crawling in first gear without pedal, neutral switch right (0) or stuck at "neutral" (1), or clutch switch stuck.  Engine model of row 288 with the car behind it: 7 km/h per 1000 rpm, 1500 kg, rolling 200 N = 4 Nm at the crank; a slope of 2 and 4 % adds 5.5 and 11 Nm.
Shown: lowest and final engine speed (under 400 rpm counts as a stall), plate, airflow.   crawl_neutral_stuck.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_idle_whole_program as I
R=7/3.6/104.72                                                     # metres per radian of the crank in first gear
class Crawl(I.Idle):
    car=0.
    def engine(s,x=0.):
        a=s.true; super().engine(x)
        if s.car: s.true=max(100.,a+(s.true-a)*.18/(.18+1500*R*R)); s.rpm=s.true; v=s.true*.007; s.e.set({0x6624:s.true,0x679C:s.true,0x65FC:v,0x6600:v})
def one(k):
    sw,slope,n=k; c=Crawl('20.19e',900.); c.run(16000); c.hold(0x65C0,1,int(sw=='neutral stuck')); c.hold(0x65D0,1,int(sw=='clutch stuck')); c.car=1.; c.true=float(n); c.e.put(0x6810,1,1); c.e.put(0x5FC0,1,1); c.load=(200+1500*9.81*slope/100)*R
    lo=[9e9,0]; t0=c.t; o=[]
    def f(cc,t):
        if cc.true<lo[0]: lo[:]=[cc.true,(t-t0)/1000]
        if t-t0 in(1000,3000,10000): o.append((round(cc.true),round(cc.f(0x7E90),1),round(cc.f(0x62DC)/.84,2),round(cc.maf,2)))
    c.run(20000,f); return k,round(lo[0]),round(lo[1],1),o,round(c.true),round(c.f(0x895C)),sorted({q for t,q in c.said(0) if t>=t0})
if __name__=='__main__':
    J=[(s,g,n) for g,n in((0,1100),(2,1100),(4,1100),(4,800)) for s in('right','neutral stuck','clutch stuck')]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        print('switch, slope %, rpm at the start | lowest rpm at s | (rpm, timing, plate %, airflow) at 1, 3, 10 s | rpm after 20 s, target | codes')
        for k,lo,t,o,e,g,q in p.imap(one,J,1): print(k,'|',lo,t,'|',*o,'|',e,g,'|',q or 'none',flush=True)
