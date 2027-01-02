#!/usr/bin/env python3
"""Row 545: a fault has been learned (+22 % and +10 % in all four airflow cells), then it is repaired and nothing is cleared.  Engine model of row 287, healthy.  How fast does AFL go back at each airflow, and what does full pedal get meanwhile?   learned_fuel_goes_back.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_fuel_learning_maf as F,one_cylinder_missing as O
def one(k):
    at,v=k; c=F.Fuel('20.19e',*O.AT[at]).warm(); c.run(6000)
    for a in(0x316C,0x3174,0x317C,0x3184): x=F.bits(v); c.e.put(a,4,x); c.e.put(a+4,4,~x&0xffffffff)
    c.run(300); s0=c.learned(); o=[]; t={}
    for s in range(1,301):
        c.run(1000); a,b=c.trims()
        if s in(10,30,60,120,180,300): o.append((s,round(a,1),round(b,1),round(c.out,3)))
        for lim in(50,10):
            if s>5 and lim not in t and abs(b)<=v*100*lim/100: t[lim]=s
        if 10 in t and s>60: break
    L=c.learned(); c.go(4500,2.4); c.run(3000); return k,s0,o,t,L,(*c.trims(),c.out)
def pull(v):
    c=F.Fuel('20.19e',*O.AT['cruise 43 g/s, 4000 rpm']).warm(); c.run(6000)
    for a in(0x316C,0x3174,0x317C,0x3184): x=F.bits(v); c.e.put(a,4,x); c.e.put(a+4,4,~x&0xffffffff)
    c.run(300); c.go(4500,2.4); c.run(3000); return v,*c.trims(),c.out
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        print('FULL PEDAL AT ONCE: learned, AFC, AFL, lambda'); [print('  %+.0f %%: %+.1f %+.1f %.3f'%(100*v,a,b,l)) for v,a,b,l in p.map(pull,(0.,.1,.22))]
        for k,s0,o,t,L,P in p.imap(one,[(a,v) for v in(.22,.10) for a in O.AT],1): print('%s, learned %+.0f %% (cells %s)\n   s, AFC, AFL, lambda: %s\n   half gone after %s s, nine tenths after %s s; cells then %s; full pedal AFC %+.1f AFL %+.1f lambda %.3f'%(k[0],100*k[1],s0,o,t.get(50,'over 300'),t.get(10,'over 300'),L,*P),flush=True)
