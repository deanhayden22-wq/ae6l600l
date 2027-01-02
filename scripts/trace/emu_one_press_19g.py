#!/usr/bin/env python3
"""Row 448: the second after a pedal press with both edits of the rebuilt 20.19g together, against 20.19f.  Whole program: pedal from closed to half way or nearly down in 0.2 s from 2300 rpm; engine speed rises with the small swings that set off the pull (item 224).
Load follows the plate with 0.35 s lag and the same table of load by plate for both files (steady log rows of item 628), so the difference in load is only what the extra plate gives.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,emu_editor_limits as M,files_19g,emu_knock_whole_program as K,change_and_compare as D; files_19g.put(M.ROMS)
PL=(0,5,12,20,27,32,37,42,60,100); LD=(.2,.3,.6,1.05,1.38,1.55,1.59,1.63,1.75,1.9)
def load(p): i=next(i for i in range(len(PL)-1) if PL[i+1]>=min(p,100)); return LD[i]+(LD[i+1]-LD[i])*(min(p,100)-PL[i])/(PL[i+1]-PL[i])
def ped(x): return .95+x/100*2.75
def one(k):
    name,gear,x1=k; acc={2:1100.,3:600.,4:330.}[gear]; kmh={2:70,3:50,4:37}[gear]*1.0
    c=W.Car(name,dict(rpm=2300.,speed=2300/kmh*1.0,pedal=ped(12),map=400.,maf=K.volts('20.19f',2300/60*.6)),gear=gear,force={0x6354:90.,0x6350:88.,0x4144:88.}); c.drive(5000); L=[.6]; out=[]; t0=c.t
    c.state(dict(rpm=2300.,speed=2300/kmh,pedal=.95,map=250.,maf=K.volts('20.19f',2300/60*.3))); c.drive(900); t0=c.t; L=[.3]
    def each(cc,t):
        ms=t-t0; i=ms//8; seg,q=divmod(i,12); b=seg*40+(q*12 if q<8 else 96-(q-8)*30) if ms<700 else 0
        rpm=2300+acc*ms/1000+(b-seg*40 if ms<700 else 0); L[0]+=(load(cc.plate)-L[0])/350; cc.rpm=rpm
        cc.e.set({0x6624:float(rpm),0x679C:float(rpm)}); p=W.V(ped(min(x1,x1*ms/200))); m=W.V(K.volts('20.19f',rpm/60*L[0])); cc.good.update({W.PEDAL1:p,W.PEDAL2:p,W.MAP:cc.pressure(100+L[0]*640),W.MAF:m})
        out.append((ms,cc.f(0x8CE0),cc.f(0x805C),cc.f(0x7E90),cc.f(0x63F8),cc.f(0x7D94)/1000,rpm,cc.f(0x64D8)))
    c.drive(1200,each); return k,out
if __name__=='__main__':
    KS=[(n,g,x) for n in('20.19f','20.19g') for g in(2,3,4) for x in(45,65)]
    with Pool(9) as p: R=dict(p.map(one,KS,1))
    bad=[]
    for g in(2,3,4):
        for x in(45,65):
            print('gear %d, pedal to %.0f %%'%(g,R['20.19f',g,x][-1][7]))
            for n in('20.19f','20.19g'):
                o=R[n,g,x]; print('  %-7s'%n,' | '.join('%4d ms: plate %4.1f pull %5.1f timing %4.1f load %.2f pulse %.1f ms'%(o[t][0],o[t][1],min(y[2] for y in o[max(0,t-50):t+50]),min(y[3] for y in o[max(0,t-50):t+50]),o[t][4],o[t][5]) for t in(100,200,300,500,800,1100)))
            a,b=R['20.19f',g,x],R['20.19g',g,x]; dl=max(q[4]-p[4] for p,q in zip(a,b)); dt=max(q[3]-p[3] for p,q in zip(a,b)); print('   most more load %.2f, most more timing at the same instant %.1f, deepest pull %.1f against %.1f'%(dl,dt,min(p[2] for p in a),min(q[2] for q in b))); bad.append((min(p[2] for p in a),min(q[2] for q in b)))
    good=all(a<-5 and abs(b/a-.5)<.06 for a,b in bad); print('P0','PASS' if good else 'FAIL','the deepest pull is half in every case'); print('ALL PASS 1' if good else 'FAIL'); sys.exit(not good)
