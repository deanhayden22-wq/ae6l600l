#!/usr/bin/env python3
"""Row 339: timing [7E90] of the whole program, 20.19e and stock, warm and steady at the spots where the logs knock (where_it_knocks_in_logs.py), at the same intake air temperature."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as E
P=((1900,1.0),(1900,1.12),(2400,1.0),(2400,1.35),(2800,1.12),(2800,1.35),(3200,1.0),(3200,1.35),(3200,1.75),(3200,2.2),(3600,1.0),(4100,2.7))
def one(k):
    n,r,l,c=k; x=E.Knock(n,r,l,float(c)); x.drive(5000); v=[]; x.drive(300,lambda a,t:v.append(a.f(0x7E90))); return k,round(sum(v)/len(v),1),0,dict(x.e.bad)
if __name__=='__main__':
    with Pool(8) as p: R={k:(a,b) for k,a,_,b in p.map(one,[(n,*q,c) for n in('20.19e','stock') for q in P for c in((20,) if q!=(3200,1.35) else (20,0,40))],1)}
    print('rpm, load, intake C | timing 20.19e, stock | difference'); D={}
    for k in R:
        if k[0]=='20.19e': a,b=R[k][0],R[('stock',)+k[1:]][0]; D[k[1:]]=a-b; print('  ',*k[1:],'| %.1f %.1f | %+.1f'%(a,b,a-b))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('W0',not any(b for _,b in R.values()),'every function ran')
    lo=[v for q,v in D.items() if q[1]<1.5]; hi=[v for q,v in D.items() if q[1]>2]
    say('W1',max(lo)<-4,'load 1.0 to 1.35: %.0f to %.0f degrees LESS than stock (stock on its Non-Cruise map, as under load)'%(-max(lo),-min(lo)))
    say('W2',min(hi)>1.5,'load over 2.0, 3200 and 4100 rpm: %.1f to %.1f degrees MORE than stock'%(min(hi),max(hi)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
