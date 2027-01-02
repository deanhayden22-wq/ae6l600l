#!/usr/bin/env python3
"""Row 505: 60 s of full pedal at a fixed speed (a long hill or a track): does anything change with time?  Whole program of 20.19e, sensors held, 4000 rpm / 2.2, 5000 / 2.1 and 3200 / 1.9; outputs every 5 s and every output that moved after the first 3 s.   full_load_minute.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M
W,K=M.W,M.K; C=dict(load=0x63F8,timing=0x7E90,factor=0x7310,pulse=0x7D94,plate=0x8CE0,torque=0x8558,duty=0x5C98,target=0x5CA4,cam=0x9244,FBKC=0x81F0,FLKC=0x828C,IAM=0x3234,AFL=0x7878)
def run(k):
    r,l,ect=k; c=W.Car('20.19e',K.state('20.19e',2600,.5),gear=4,force={**M.WARM,0x6350:ect,0x4144:ect,0x971C:0,0x9704:0,0x653C:1.,0x6552:1}); c.drive(45000); t0=c.t; c.state(K.state('20.19e',r,l)); o={}
    for s in range(1,61): c.drive(1000); o[s]=[c.f(a) for a in C.values()]+[c.b(0x7D80)]
    return k,o,[(round(t/1000,1),q) for t,q in c.said(t0)]
if __name__=='__main__':
    with Pool(4) as p:
        for k,o,s in p.imap(run,[(4000,2.2,88.),(5000,2.1,88.),(3200,1.9,88.),(4000,2.2,104.)],1):
            print('\n%d rpm, load %.1f, coolant %d C; codes %s'%(*k,s)); print('   s  '+' '.join('%8s'%x for x in C)+'  cut')
            for t in(1,2,3,5,10,15,20,30,45,60): print('  %3d '%t+' '.join('%8.2f'%x for x in o[t][:-1])+'  %d'%o[t][-1])
            print('   moved after 3 s:',', '.join('%s %.2f to %.2f'%(n,min(o[t][i] for t in range(3,61)),max(o[t][i] for t in range(3,61))) for i,n in enumerate(C) if max(o[t][i] for t in range(3,61))-min(o[t][i] for t in range(3,61))>1e-3*max(1,abs(o[3][i]))) or 'nothing')
