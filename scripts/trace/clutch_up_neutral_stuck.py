#!/usr/bin/env python3
"""Row 552: moving off in first gear with a clutch that takes hold over 0.7, 1.5 or 3 s, without pedal and with a little pedal, neutral switch right or stuck at "neutral".  Engine model of row 288, car 1500 kg, first gear 7 km/h per 1000 rpm, 4 Nm of rolling resistance at the crank, clutch up to 120 Nm.
With the right switch [65C0] goes to 0 when first gear is put in, 1 s before the clutch bites; the clutch switch goes to 0 when it starts to bite.   clutch_up_neutral_stuck.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_idle_whole_program as I
R=7/3.6/104.72; JC=1500*R*R
class Off(I.Idle):
    bite=None; T=1.; car=0.; lock=False
    def engine(s,x=0.):
        if s.bite is None or s.t<s.bite: return super().engine(x)
        if s.lock:
            a=s.true; s.load=4.; super().engine(x); s.true=max(50.,a+(s.true-a)*.18/(.18+JC)); s.car=s.true
        else:
            c=120*min(1.,(s.t-s.bite)/1000/s.T); s.load=c; super().engine(x); s.car+=max(0.,c-4)/JC*9.549*.001
            if s.car>=s.true: s.lock=True
        s.rpm=s.true; v=s.car*.007; s.e.set({0x6624:s.true,0x679C:s.true,0x65FC:v,0x6600:v})
def one(k):
    sw,T,ped=k; c=Off('20.19e',900.); c.run(16000); c.hold(0x65C0,1,1); c.hold(0x65D0,1,1); c.run(1000)
    if sw=='right': c.hold(0x65C0,1,0)
    if ped: c.good.update({a:I.W.V(1.018+ped/52.7) for a in(I.W.PEDAL1,I.W.PEDAL2)})
    c.run(1000); c.hold(0x65D0,1,0); c.T=T; c.bite=c.t; lo=[9e9,0]; t0=c.t; r0=c.true; stall=[None]
    def f(cc,t):
        if cc.true<lo[0]: lo[:]=[cc.true,(t-t0)/1000]
        if cc.true<400 and stall[0] is None: stall[0]=(t-t0)/1000
    c.run(8000,f); return k,round(r0),round(lo[0]),round(lo[1],1),stall[0],round(c.true),round(c.car*.007,1)
if __name__=='__main__':
    J=[(s,T,p) for p in(0,4) for T in(.7,1.5,3.) for s in('right','stuck')]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        print('switch | clutch full after s | pedal % | rpm before | lowest rpm at s | under 400 rpm at s | rpm and km/h after 8 s')
        for (s,T,pd),r0,lo,t,st,e,v in p.imap(one,J,1): print('%s | %.1f | %d | %d | %d at %.1f | %s | %d, %.1f'%(s,T,pd,r0,lo,t,st or 'never',e,v),flush=True)
