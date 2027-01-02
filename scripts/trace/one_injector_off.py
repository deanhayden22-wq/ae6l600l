#!/usr/bin/env python3
"""Row 541: one of four injectors flows 20 or 10 % less or more, engine model of row 287.  The front sensor sees the mean of the four; lambda of each cylinder = its air / its fuel.  Two minutes at 28 or 43 g/s, then full pedal 4500 rpm, load 2.4.   one_injector_off.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import dead_cylinder_idle_codes as D,one_cylinder_missing as O
def one(k):
    at,f=k; c=D.Clean('20.19e',*O.AT[at]).warm(); c.run(8000); m=(3+f)/4; c.flex/=m; t0=c.t; c.run(120000); a,b=c.trims(); l=c.out; q=sorted({x for t,x in c.said(0) if t>=t0 and x in('P0171','P0172','P219A','P2187','P2188')})
    c.go(4500,2.4); c.run(3000); return k,m,(a,b,l*m,l*m/f),(*c.trims(),c.out*m,c.out*m/f,c.f(0x7E90)),q
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        print('injector | where learned | after 120 s: AFC AFL, lambda of the good cylinders, of the bad one | full pedal: AFC AFL, good, bad, timing | mixture codes')
        for (at,f),m,u,v,q in p.imap(one,[(a,f) for a in('cruise 28 g/s, 2800 rpm','cruise 43 g/s, 4000 rpm') for f in(1.,.8,.9,1.1,1.2)],1): print('%.0f %% | %s | %+.1f %+.1f, %.3f, %.3f | %+.1f %+.1f, %.3f, %.3f, %.1f | %s'%(100*f,at,*u,*v,q or 'none'),flush=True)
