#!/usr/bin/env python3
"""Row 497: how much timing do coolant and intake air take out?  Whole program, steady, no knock, IAM 1; finished timing [7E90] against coolant 85 C and intake air 25 C at the same point.  20.19e (stock with "stock").
Coolant 60 to 110 C by intake air 0 to 70 C at 3000 rpm / load 0.5, 3000 / 1.5 and 4400 / 2.4.   timing_by_temperature.py [file] [workers]"""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M
W,K=M.W,M.K; EC=(60,70,80,85,90,95,100,105,110); IA=(0,15,25,35,45,55,70); PT=((3000,.5),(3000,1.5),(4400,2.4)); F=lambda c:round(c*1.8+32)
def run(k):
    n,(r,l),e=k; o={}
    c=W.Car(n,K.state(n,r,l),gear=4,force={**M.WARM,0x6364:25.,0x6350:float(e),0x6354:float(e),0x4144:float(e)}); c.drive(8000)
    for a in IA: c.e.set({0x6364:float(a)}); c.hold(0x6364,4,struct.unpack('>I',struct.pack('>f',a))[0]) if hasattr(c,'hold') else c.e.c.fval.__setitem__(0x6364,struct.unpack('>I',struct.pack('>f',a))[0]); c.drive(1500); o[a]=c.f(0x7E90)
    return k,o
if __name__=='__main__':
    n=sys.argv[1] if len(sys.argv)>1 else '20.19e'
    with Pool(int(sys.argv[2]) if len(sys.argv)>2 else 3) as p: R=dict(p.imap_unordered(run,[(n,q,e) for q in PT for e in EC],1))
    for q in PT:
        b=R[n,q,85][25]; print('\n%s, %d rpm, load %.1f: %.1f degrees at coolant 185 F, intake air 77 F; change from there'%(n,*q,b)); print('  coolant F \\ air F '+''.join('%7d'%F(a) for a in IA))
        for e in EC: print('  %13d     '%F(e)+''.join('%+7.1f'%(R[n,q,e][a]-b) for a in IA))
