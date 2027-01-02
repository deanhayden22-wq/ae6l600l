#!/usr/bin/env python3
"""Row 500: the speed signal stuck at 0 while driving (the network says 0, no code: item 353).  Whole program of 20.19e, 3rd gear, full pedal and part pedal from 2500 rpm: where are the injectors cut, and what else changes?   speed_stuck_at_zero.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M
W,K=M.W,M.K
def run(k):
    n,stuck,what=k; st=lambda r,l:{**K.state(n,r,l),**({'speed':0.} if stuck else {})}; l={'full pedal':2.2,'half boost':1.5,'light':.5}[what]
    c=W.Car(n,st(2500,l),gear=3,force={**M.WARM,0x971C:0,0x9704:0,0x653C:1.,0x6552:1}); c.drive(12000); t0=c.t; o=[]; cut=None; back=None
    a={x:round(c.f(v),2) for x,v in dict(timing=0x7E90,load=0x63F8,plate=0x8CE0,duty=0x5C98,target=0x5CA4,torque=0x8558).items()}; a['gear']=c.b(0x5FC0)
    for r in list(range(2500,7001,25)):
        c.state(st(r,l)); c.drive(25)
        if c.b(0x7D80) and cut is None: cut=r
    for r in range(7000,2500,-25):
        c.state(st(r,l)); c.drive(25)
        if cut and not c.b(0x7D80) and back is None: back=r
    return k,a,cut,back
if __name__=='__main__':
    J=[(n,s,w) for n in('20.19e','stock') for w in('full pedal','half boost','light') for s in(0,1)]
    with Pool(4) as p:
        for k,a,cut,back in p.imap(run,J,1): print('%-7s %-11s speed %-11s cut from %s, fuel back at %s | at 2500: %s'%(k[0],k[2],'stuck at 0' if k[1] else 'right',cut,back,a))
