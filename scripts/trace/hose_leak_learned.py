#!/usr/bin/env python3
"""Row 551: a split hose between airflow sensor and turbo of 20, 30 or 40 mm (model of row 544), two minutes of cruise at 43 or 56 g/s, then full pedal 4500 rpm load 2.4; codes counted from the start of the leak.   hose_leak_learned.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import leaks as L, dead_cylinder_idle_codes as D
PT={**{k:v for k,v in L.PT.items() if k.startswith('cruise')},'cruise 56 g/s, 4200 rpm':(4200,.8)}
class Leak(D.Clean):
    mm=0
    def where(s,rpm,load):
        L.hole_mm=s.mm; g=load*rpm/60; d=-L.hole(s.mm,L.ATM,L.ATM-3*(g/200)**2); s.d=d; x=L.F.Fuel.where(s,rpm,load); x['maf']=L.F.volts(s.name,max(.8,g+d)); return x
def one(k):
    mm,at=k; c=Leak('20.19e',*PT[at]).warm(); c.run(8000); c.mm=mm; c.go(*PT[at]); t0=c.t; c.run(120000); d=c.d; u=(*c.trims(),c.out); q=sorted({(x,round((t-t0)/1000)) for t,x in c.said(0) if t>=t0 and x in('P0171','P0101','P0102','P0068')})
    CELLS=c.learned(); first={}; [first.setdefault(x,s) for x,s in q]; c.go(4500,2.4); c.run(3000); return k,d,u,(*c.trims(),c.out,c.d,c.f(0x7E90)),first,CELLS
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        print('split mm | learned at | missing air g/s | AFC AFL lambda after 120 s | full pedal: AFC AFL lambda, missing air, timing | codes at s | learned cells')
        for (m,a),d,u,v,q,L4 in p.imap(one,[(m,a) for a in('cruise 43 g/s, 4000 rpm','cruise 56 g/s, 4200 rpm') for m in(0,20,30,40)],1): print('%d | %s | %.1f | %+.1f %+.1f %.3f | %+.1f %+.1f %.3f, %.1f, %.1f | %s | %s'%(m,a,d,*u,*v,q or 'none',L4),flush=True)
