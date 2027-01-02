#!/usr/bin/env python3
"""Row 503: how fast may the pedal go down before tip-in fuel and the tip-in timing pull act?  Whole program of 20.19e and 20.19g, warm, 3rd gear, 2300 or 3200 rpm: coasting, or light cruise at 10 % pedal, then to 30 or 65 % pedal in 0.1 to 3 s.
Load follows the plate as in emu_one_press_19g.py; rpm climbs with the same small driveline swings for every press (item 224: they set off the pull).
Tip-in: sum of the extra pulses (us) and their number.  Pull: deepest [805C].   press_speed.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_one_press_19g as O
W,K,ped,load=O.W,O.K,O.ped,O.load
def run(k):
    name,rpm0,x0,x1,sec=k; l0=.3 if x0==0 else .5; g=lambda r,l:K.volts('20.19f',r/60*l)
    c=W.Car(name,dict(rpm=float(rpm0),speed=rpm0/50,pedal=ped(12),map=400.,maf=g(rpm0,.6)),gear=3,force={0x6354:90.,0x6350:88.,0x4144:88.,0x971C:0,0x9704:0,0x653C:1.,0x6552:1}); c.drive(45000)
    c.state(dict(rpm=float(rpm0),speed=rpm0/50,pedal=ped(x0) if x0 else .95,map=100+l0*640,maf=g(rpm0,l0))); c.drive(900); t0=c.t; L=[l0]; r=dict(pulses=0,fuel=0.,pull=0.,rate=0.,low=99.); w=[0,c.f(0x8CE0)]
    def each(cc,t):
        ms=t-t0; i=ms//8; q=i%12; b=q*12 if q<8 else 96-(q-8)*30; rpm=rpm0+500*ms/1000+(b if ms<sec*1000+700 else 0); L[0]+=(load(cc.plate)-L[0])/350; cc.rpm=rpm
        cc.e.set({0x6624:float(rpm),0x679C:float(rpm)}); p=W.V(ped(x0+(x1-x0)*min(1,ms/1000/sec))); m=W.V(g(rpm,L[0])); cc.good.update({W.PEDAL1:p,W.PEDAL2:p,W.MAP:cc.pressure(100+L[0]*640),W.MAF:m})
        n=cc.b(0x7C5C)
        if n!=w[0] and n: r['pulses']+=1; r['fuel']+=cc.f(0x7C3C)
        w[0]=n; r['pull']=min(r['pull'],cc.f(0x805C)); r['low']=min(r['low'],cc.f(0x7E90))
        if ms%50==0: r['rate']=max(r['rate'],(cc.f(0x8CE0)-w[1])*20); w[1]=cc.f(0x8CE0)
    c.drive(int(sec*1000)+1000,each); return k,r
if __name__=='__main__':
    T=(.1,.2,.4,.7,1.,1.5,3.); F=('20.19e','20.19g'); P=((0,30),(0,65),(10,30),(10,65)); J=[(n,r,a,b,t) for n in F for r in(2300,3200) for a,b in P for t in T]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p: R=dict(p.imap_unordered(run,J,1))
    for n in F:
        for r in(2300,3200):
            for a,b in P:
                print('\n%s, %d rpm, %s to %d %% pedal in'%(n,r,'coasting' if a==0 else '%d %%'%a,b))
                for t in T: x=R[n,r,a,b,t]; print('   %.1f s: plate %4.0f %%/s at most; tip-in %2d pulses, %5.0f us together; timing pull %5.1f, lowest timing %5.1f'%(t,x['rate'],x['pulses'],x['fuel'],x['pull'],x['low']))
