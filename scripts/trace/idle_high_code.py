#!/usr/bin/env python3
"""Row 563: why P0507 did not come in item 751.  Warm idle with 3 and 5 g/s past the throttle; every condition of the test (item 326) once a second, and what it needs to pass.   idle_high_code.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_idle_whole_program as I,clears_after_repair as Q
class Clean(I.Idle):
    """Idle with the codes of this setup switched off: no cam signal, no sensor heaters, half the switches (they block other tests)"""
    def __init__(s,*a,**k):
        Q.recs('P0171'); r=bytearray(I.W.M.ROMS['20.19e'])
        for n,q in Q.C.records(bytes(r)).items():
            if Q.C.name(q[0]) in Q.RIG+['P0616']: r[0x9A770+n]=0
        rom=bytes(r); i=I.W.Car.__init__
        def init(z,name,st,**kw): i(z,name,st,rom=rom,**{**kw,'force':{0x971C:0,0x9704:0,**(kw.get('force') or {})}})
        I.W.Car.__init__=init
        try: super().__init__(*a,**k)
        finally: I.W.Car.__init__=i
L=lambda c,a:round(c.f(a),3)
COND=(('intake pressure [620C]',lambda c:L(c,0x620C)),('byte [5BE3]',lambda c:c.b(0x5BE3)),('neutral [65C0]',lambda c:c.b(0x65C0)),('coolant [6350]',lambda c:L(c,0x6350)),('passes since start [67EA]',lambda c:int.from_bytes(bytes([c.b(0x67EA),c.b(0x67EB)]),'big')),('idle feedback on [8910]',lambda c:c.b(0x8910)),('lambda [653C]',lambda c:L(c,0x653C)),('speed [65FC]',lambda c:L(c,0x65FC)),('plate over idle [62F8]',lambda c:L(c,0x62F8)),('anti-stall [8B60]',lambda c:L(c,0x8B60)),('[65B1]',lambda c:c.b(0x65B1)),('[726C]',lambda c:c.b(0x726C)),('rpm',lambda c:L(c,0x6624)),('target [895C]',lambda c:L(c,0x895C)),('[8998]',lambda c:L(c,0x8998)),('[8AE4]',lambda c:L(c,0x8AE4)),('at the lower limit [89EB]',lambda c:c.b(0x89EB)),('[89EA]',lambda c:c.b(0x89EA)),('steady passes [A350]',lambda c:c.b(0xA350)),('[A351]',lambda c:c.b(0xA351)),('steps high [A352]',lambda c:c.b(0xA352)),('may judge [A354]',lambda c:c.b(0xA354)),('not too high [A356]',lambda c:c.b(0xA356)))
def one(k):
    x,clean=k; c=(Clean if clean else I.Idle)('20.19e',900.); c.run(16000)
    c.leak=x; t0=c.t; T={n:set() for n,_ in COND}; mx=[0]
    def each(cc,t):
        if (t-t0)%1000==0 and t-t0>10000:
            for n,f in COND: T[n].add(f(c))
    c.run(100000,each); return k,{n:(min(v),max(v)) for n,v in T.items()},sorted({(q,round((t-t0)/1000)) for t,q in c.said(0) if t>=t0})[:8]
if __name__=='__main__':
    with Pool(4) as p: R=p.map(one,[(5.,0),(0.,1),(2.,1),(2.5,1),(3.,1),(5.,1)],1)
    print('condition | '+' | '.join('%g g/s%s'%(x,', own codes off' if l else '') for (x,l),_,_ in R))
    for n,_ in COND: print(n,'|',' | '.join('%g to %g'%r[n] for _,r,_ in R))
    print('codes |',' | '.join(str(q or 'none') for *_,q in R))
