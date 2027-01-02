#!/usr/bin/env python3
"""Row 486: how far the throttle plate moves for 1 % of pedal, everywhere.  Whole program of stock, 20.19e and 20.19g: steady rpm, the pedal sensor pushed slowly from rest to the floor in 12 s, pedal [64D8], torque request [8558] and plate target [8CE0] read every 20 ms.
Slope = plate points per 1 % pedal, over a window of 2 % pedal."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_each_table_moves as P,emu_what_tables_move_more as M
K,W=M.K,M.W; RPM=(1600,2000,2400,2700,3000,3300,3600,4000,4400); B=(0,4,8,12,16,20,25,30,35,40,50,60,70,80,100); FILES=('stock','20.19e','20.19g')
def run(k):
    n,r=k; st=dict(rpm=float(r),speed=r*.025,pedal=.5,map=500.,maf=K.volts(n,r/60*.5)); c=W.Car(n,st,gear=4,force=M.WARM); c.drive(5000); R=[]
    def each(cc,t):
        if t%20==0: R.append((cc.f(0x64D8),cc.f(0x8558),cc.f(0x8CE0)))
    for i in range(240): c.state(dict(st,pedal=.5+4.2*i/240)); c.drive(50,each)
    return k,R
def slopes(R):
    """{band: (largest slope in it, pedal there, torque per 1 % there)}"""
    o={}; R=[x for i,x in enumerate(R) if i==0 or x[0]>R[i-1][0]+1e-4]
    for i,x in enumerate(R):
        j=next((j for j in range(i,len(R)) if R[j][0]>=x[0]+2.),None)
        if j is None: break
        d=R[j][0]-x[0]; s=(R[j][2]-x[2])/d; b=next(b for b in range(len(B)-1) if B[b]<=x[0]+d/2<B[b+1] or b==len(B)-2)
        if b not in o or s>o[b][0]: o[b]=(s,x[0]+d/2,(R[j][1]-x[1])/d)
    return o
if __name__=='__main__':
    with Pool(8) as p: O={k:(slopes(R),R) for k,R in p.imap_unordered(run,[(n,r) for n in FILES for r in RPM],1)}
    for n in FILES:
        print('%s: steepest place in each pedal band, plate points per 1 %% pedal'%n); print('  rpm  '+' '.join('%7s'%('%d-%d'%(B[b],B[b+1])) for b in range(len(B)-1)))
        for r in RPM: print('  %4d '%r+' '.join('%7.1f'%O[n,r][0][b][0] if b in O[n,r][0] else '      .' for b in range(len(B)-1)))
    at=lambda R,p:min(R,key=lambda x:abs(x[0]-p)); print('plate at 5, 10, 15, 20, 30, 50, 70, 75 %% pedal')
    for n in FILES:
        for r in(2000,3000,4000): print('  %-6s %4d  '%(n,r)+' '.join('%5.1f'%at(O[n,r][1],p)[2] for p in(5,10,15,20,30,50,70,75)))
