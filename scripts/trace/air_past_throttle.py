#!/usr/bin/env python3
"""Row 556: warm idle with measured air getting past the throttle (as in June, item 744): 0 to 5 g/s more than the plate passes.  Engine model of row 288, 90 s, neutral.   air_past_throttle.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_idle_whole_program as I
def one(x):
    c=I.Idle('20.19e',900.); c.run(16000); c.leak=x; t0=c.t; c.run(90000); n=c.now(); return x,n,sorted({(q,round((t-t0)/1000)) for t,q in c.said(0) if t>=t0 and q in('P0506','P0507','P0101','P0068','P0171','P0172')})[:4],c.b(0x89EB)
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        print('air past the throttle g/s | rpm, target | throttle % | airflow g/s | timing | feedback air, learned | at its lower limit | codes at s')
        for x,n,q,l in p.imap(one,(0.,.5,1.,1.5,2.,2.5,3.,4.,5.),1): print('%.1f | %d, %d | %.2f | %.2f | %.1f | %s, %s | %d | %s'%(x,n['rpm'],n['target'],n['thr'],n['maf'],n['timing'],n['fb'],n['learned'],l,q or 'none'),flush=True)
