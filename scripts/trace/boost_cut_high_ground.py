#!/usr/bin/env python3
"""Row 501: full pedal on high ground with a turbo that answers the duty (model of emu_boost_loop_whole_program.py): does the boost-limit fuel cut come before the target boost is left?  Item 418 worked it out from tables only.
Files 20.19e, 20.19g, stock; 3rd and 5th gear; outside pressure 14.4 down to 11.5 psi; the turbo as in the logs, or 2 psi weaker.   boost_cut_high_ground.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_boost_loop_whole_program as B
W,PSI=B.W,B.PSI
def run(k):
    n,gear,atm,weak=k; a=atm*PSI; s={'p':0.,'rpm':2800.}; top={3:6200.,5:4300.}[gear]
    st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+atm)*PSI,maf=B.volts(n,min(430.,.095*(s['p']+atm)*s['rpm']/60)),speed=B.SPEED[gear]*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=gear,force={**B.HEALTHY_NET,0x6354:90.,0x6898:a,0x689C:a}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(45000); t0=c.t; duty=[75.]; L=[]
    def each(_,t):
        if t%10: return
        duty.append(c.f(0x5C98)); duty[:]=duty[-8:]; s['rpm']=min(top,s['rpm']+B.RAMP[gear]/100); goal=B.at(B.HOLD,s['rpm'])-weak+.55*(duty[0]-60); goal=max(goal,6.)
        if c.b(0x7D80): goal=0.
        s['p']+=max(-30.,min(B.at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4)); L.append(((t-t0)/1000,s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.b(0x7D80)))
    c.drive(11000 if gear==5 else 7000,each); cut=next((x for x in L if x[5]),None); hi=max(L,key=lambda x:x[2])
    return k,dict(top=round(hi[2],1),absolute=round(hi[2]+atm,1),target=round(max(x[3] for x in L),1),cut=cut and (round(cut[0],1),round(cut[1]),round(cut[2],1)),cut_s=round(sum(bool(x[5]) for x in L)/100,1),duty_after=cut and max((round(x[4],1) for x in L if x[0]>cut[0]+.3),default=None),codes=[(t,q) for t,q in c.said(t0) if q in('P0108','P0107','P0244','P0245','P0068','P0234')])
if __name__=='__main__':
    J=[(n,g,a,w) for n in('20.19e','20.19g','stock') for g in(3,5) for a in(14.4,13.7,13.3,12.9,12.2,11.5) for w in(0,2)]
    print('file, gear, outside psi, turbo weaker by | highest boost psi, psi absolute, highest target, first cut (s, rpm, psi), seconds cut, codes')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for k,r in p.imap(run,J,1): print(*k,'|',', '.join('%s %s'%x for x in r.items()),flush=True)
