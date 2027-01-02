#!/usr/bin/env python3
"""Row 528: from a steady 65 mph in 5th to full pedal, staying in 5th or after a downshift to 4th or 3rd (clutch down 0.35 s, pedal lifted, or a short blip), whole program of 20.19e with the turbo model of item 478.
Engine speeds from the gear speeds of item 484 in after_gear_change.py.   downshift_full_pedal.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import after_gear_change as A
W,volts,at,PSI,ATM,SPEED=A.W,A.volts,A.at,A.PSI,A.ATM,{**A.SPEED,5:35.}; OFF=350; KMH=104.6; PULL={5:330.,4:520.,3:950.}
def run(k):
    to,blip=k; r5=KMH/SPEED[5]*1000; s={'p':-4.5,'rpm':r5,'g':5,'v':KMH}; st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=volts('20.19e',max(4.,min(430.,.095*(s['p']+ATM)*s['rpm']/60))),speed=s['v'])
    c=A.car('20.19e',st(1.35)); c.e.set({0x6810:5,0x5FC0:5}); c.drive(45000); duty=[60.]; L=[]; off=OFF if to<5 else 0; n=[0]
    def f(_,t):
        e=n[0]; n[0]+=1; duty.append(c.f(0x5C98)); duty[:]=duty[-80:]; goal=-10.; ped=4.4; r=60.
        if e<off:
            if e==0: c.e.set({0x65D0:1})
            ped=2.4 if blip and 80<e<250 else 1.; new=KMH/SPEED[to]*1000; s['rpm']+=((new-r5)/off) if blip else (-1.2 if e<300 else (new-r5+360)/50)
            s['p']+=(-10-s['p'])*.01 if ped<2 else (-3-s['p'])*.01
        else:
            if e==off: s['g']=to; s['rpm']=KMH/SPEED[to]*1000; c.e.set({0x6810:to,0x5FC0:to,0x65D0:0})
            s['rpm']+=PULL[to]/1000; s['v']=s['rpm']*SPEED[to]/1000; goal=at(A.HOLD,min(7000.,s['rpm']))+.55*(duty[0]-60); r=60. if s['p']<0 else at([(3000,8.),(3600,12.),(4200,20.),(7000,26.)],s['rpm'])
            s['p']+=max(-30.,min(r,(goal-s['p'])/.35))/1000
        c.state(st(ped)); c.e.set({0x65FC:s['v'],0x6600:s['v']})
        L.append((e,s['rpm'],s['p'],c.f(0x7E90),c.b(0x7D80)&15,c.f(0x62DC),c.f(0x5C98),c.f(0x7310),c.f(0x805C),c.f(0x7EC8),c.f(0x63F8)))
    c.drive(5000,f); return k,L
if __name__=='__main__':
    with Pool(3) as p:
        for (to,b),L in p.imap(run,((5,0),(4,0),(3,0),(3,1)),1):
            x=lambda g: next((l[0]/1000 for l in L if g(l)),None)
            print('\n%s: full pedal open plate after %s s, 0 psi %s s, 10 psi %s s, 16 psi %s s, 17.5 psi %s s; fuel cut (any channel) %d ms, tip-in pull over 1 deg %d ms, most %.1f'%('5th kept' if to==5 else '5th to %d%s'%(to,' with a blip' if b else ''),x(lambda l:l[5]>80),x(lambda l:l[2]>=0),x(lambda l:l[2]>=10),x(lambda l:l[2]>=16),x(lambda l:l[2]>=17.5),sum(l[4]>0 for l in L),sum(abs(l[8])>1 for l in L),max(abs(l[8]) for l in L)))
            for t in(0,100,200,300,350,400,500,600,800,1000,1500,2000,3000,4500): print('  %4d ms %5d rpm %5.1f psi | timing %5.1f cut %2d plate %4.1f duty %4.1f fuel factor %.2f tip-in pull %.1f lift pull %.1f load %.2f'%L[t])
