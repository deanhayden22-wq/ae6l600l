#!/usr/bin/env python3
"""Row 522: a gear change with the pedal held flat against one with the pedal lifted, whole program of 20.19e, turbo model of item 478.  3rd to 4th at 6000 rpm, clutch down 0.35 s.  With the pedal flat rpm climbs 8000 per second while fuel flows and falls 3000 per second in a cut (assumed).  In a full cut boost falls by 10 or 30 psi per second (assumed: no exhaust heat for the turbo).  Then rpm drops to the 4th gear rpm.
shift_pedal_down.py"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import after_gear_change as A
W,volts,at,PSI,ATM,SPEED=A.W,A.volts,A.at,A.PSI,A.ATM,A.SPEED; OFF=350
def run(k):
    flat,clutch,fall=k; s={'p':0.,'rpm':3200.}; g=[3]; st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=volts('20.19e',max(4.,min(430.,.095*(s['p']+ATM)*s['rpm']/60))),speed=SPEED[g[0]]*s['v']/1000)
    s['v']=3200.; c=A.car('20.19e',{**st(1.15),'map':500.,'maf':1.75}); c.drive(45000); duty=[75.]; S=[None]; L=[]
    def f(_,t):
        duty.append(c.f(0x5C98)); duty[:]=duty[-80:]; cut=c.b(0x7D80)&15; ped=4.4; r=60.
        if S[0] is None:
            s['rpm']+=.55; s['v']=s['rpm']; r=at([(3000,8.),(3600,12.),(4200,20.),(7000,26.)],s['rpm'])
            if s['rpm']>=6000: S[0]=t; c.e.set({0x65D0:clutch})
        else:
            e=t-S[0]
            if e<OFF:
                if flat: s['rpm']+=-3. if cut==15 else 8.
                else: ped=1.; s['rpm']-=6000*(1-SPEED[3]/SPEED[4])/OFF
            else:
                if g[0]==3: g[0]=4; s['v']=6000*SPEED[3]/SPEED[4]; c.e.set({0x6810:4,0x5FC0:4,0x65D0:0})
                s['rpm']+=max(-25.,min(.26,s['v']-s['rpm'])); s['v']+=.26; r=60. if e<OFF+200 else 25.
        lift=S[0] is not None and not flat and t-S[0]<OFF
        goal=-10. if lift else at(A.HOLD,min(7000.,s['rpm']))+.55*(duty[0]-60)
        s['p']+=(-10-s['p'])*.01 if lift else -fall/1000 if cut==15 and s['p']>0 else max(-30.,min(r,(goal-s['p'])/.35))/1000
        c.state(st(ped)); c.e.set({0x65FC:SPEED[g[0]]*s['v']/1000,0x6600:SPEED[g[0]]*s['v']/1000})
        if S[0] is not None: L.append((t-S[0],s['rpm'],s['p'],c.f(0x7E90),cut,c.f(0x62DC),c.f(0x5C98),c.f(0x7310),c.f(0x7EC8),c.f(0x805C)))
    c.drive(int(2800/.55)+2200,f); return k,L,c.said(A.__dict__.get('T0',0))
if __name__=='__main__':
    J=((0,1,0),(1,1,10),(1,1,30),(1,0,30)); N=lambda k:('pedal flat, boost falls %d psi/s in a cut'%k[2]+('' if k[1] else ', clutch switch not seen')) if k[0] else 'pedal lifted'
    with Pool(4) as p:
        for k,L,said in p.imap(run,J,1):
            print('\n%s: highest rpm %d, highest boost %.1f psi, full cut %d ms in all, codes %s'%(N(k),max(x[1] for x in L),max(x[2] for x in L),sum(x[4]==15 for x in L),sorted({q for _,q in said})))
            for t in(0,50,100,150,200,300,350,400,450,500,600,800,1000,1500,2000):
                x=min(L,key=lambda q:abs(q[0]-t)); print('  %4d ms %5d rpm %5.1f psi | timing %5.1f cut %2d plate %4.1f duty %4.1f fuel factor %.2f lift pull %.1f tip-in pull %.1f'%x)
