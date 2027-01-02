#!/usr/bin/env python3
"""Row 514: the first 1.5 s after a full-pedal upshift against the same rpm, pressure and airflow held steady, in the whole program of 20.19e / 20.19g.  The shift is the one of emu_upshift_full_pedal.py (3rd to 4th, pedal up 0.4 or 0.8 s, clutch switch down meanwhile), the turbo model that of item 478.
At moments after the pedal is down again every value is compared with a run that had 8 s to settle at that very state.   after_gear_change.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
from emu_boost_loop_whole_program import at,HOLD,HEALTHY_NET,PSI
SPEED={3:20.,4:26.5}; ATM=14.4; WHEN=(50,100,200,300,500,700,1000,1500)
CELLS=(('timing',0x7E90),('base',0x7F0C),('cam target',0x9244),('fuel factor',0x7310),('FBKC',0x81F0),('tip-in pull',0x805C),('plate',0x62DC),('load',0x63F8),('lift pull',0x7EC8))
def vals(c): return {**{n:c.f(a) for n,a in CELLS},'map pair':c.f(0x90A8),'knock steps allowed':float(c.b(0x8234)),'pulse':c.f(0x7D94)}
def car(n,st): 
    c=W.Car(n,st,gear=3,force={**HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI,0x653C:1.,0x6552:1}); [c.e.put(x,1,0) for x in HEALTHY_NET]; return c
def run(k):
    n,first,off=k; s={'p':0.,'rpm':3200.}; g=[3]
    def st(ped): return dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=volts(n,max(4.,min(430.,.095*(s['p']+ATM)*s['rpm']/60))),speed=SPEED[g[0]]*s['rpm']/1000)
    c=car(n,{**st(1.15),'map':500.,'maf':1.75}); c.drive(45000); duty=[75.]; S=[None]; out={}
    def f(_,t):
        if t%10: return
        duty.append(c.f(0x5C98)); duty[:]=duty[-8:]; ped=4.4
        if S[0] is None:
            s['rpm']+=5.5; r=at([(3000,8.),(3600,12.),(4200,20.),(7000,26.)],s['rpm'])
            if s['rpm']>=first: S[0]=t; c.e.set({0x65D0:1})
        if S[0] is not None:
            e=t-S[0]
            if e<off: ped=1.0; s['rpm']-=first*(1-SPEED[3]/SPEED[4])/(off/10); s['p']+=(-10-s['p'])*.10
            else:
                if g[0]!=4: c.e.set({0x6810:4,0x5FC0:4,0x65D0:0}); g[0]=4
                s['rpm']+=2.6; r=60. if e<off+200 else 25.
        if S[0] is None or t-S[0]>=off: goal=at(HOLD,s['rpm'])+.55*(duty[0]-60); s['p']+=max(-30.,min(r,(goal-s['p'])/.35))/100
        now=st(ped); c.state(now)
        if S[0] is not None and t-S[0]-off in WHEN: out[t-S[0]-off]=(dict(now),vals(c),s['p'])
    c.drive(int((first-3200)/.55)+off+1700,f); Z=[]
    for w in WHEN:
        now,v,p=out[w]; h=car(n,now); h.e.set({0x6810:4,0x5FC0:4}); h.drive(50000); q=vals(h); Z.append((w,now['rpm'],p,v,q))
    return k,Z
if __name__=='__main__':
    K=[(n,r,o) for n in('20.19e','20.19g') for r in(3500.,4800.,6000.) for o in(400,800)]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for k,Z in p.imap(run,K,1):
            print('\n%s, shift at %d rpm, pedal up %d ms: after the shift (held steady)'%k)
            for w,r,b,v,q in Z: print('  %4d ms %5d rpm %5.1f psi | '%(w,r,b)+', '.join('%s %.2f (%.2f)'%(n,v[n],q[n]) for n in v if abs(v[n]-q[n])>.02*max(1,abs(q[n])) ),flush=True)
