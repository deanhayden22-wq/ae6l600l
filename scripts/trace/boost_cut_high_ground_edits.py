#!/usr/bin/env python3
"""Row 508: the pull of row 501 in 4th gear as well, and two edits of 20.19e against the cut: the target taken down on high ground only, or the limit raised on high ground only.   boost_cut_high_ground_edits.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_check_tune as T,emu_boost_loop_whole_program as B
W,PSI=B.W,B.PSI
SPEED={3:20.,4:26.5,5:35.}; RAMP={3:550.,4:290.,5:130.}; TOP={3:6200.,4:5600.,5:4300.}          # 4th gear ramp: between the logged 3rd and 5th, by the ratio (assumed)
COMP,LIM='Target Boost Compensation (Atm. Pressure)_','Boost Limit (Fuel Cut)_'
ED={'as it is':lambda:None,
    'target -10 % at 12.96 psi, -20 % at 11.22':lambda:T.tab(COMP,lambda x,y,v:min(v,-10.) if 12.5<(x if x<100 else y)<13.5 else min(v,-20.) if 11<(x if x<100 else y)<12 else v),
    'limit at 12.96 psi as at 14.7 psi':None}
def raised():
    X,Y,v=T.C.grid(T.BASE,LIM); atmx=max(X)<100; hi={}
    for j,y in enumerate(Y):
        for i,x in enumerate(X):
            k=y if atmx else x; hi[k]=max(hi.get(k,0),v[j][i])
    return T.tab(LIM,lambda x,y,q:hi[y if atmx else x])
ED['limit at 12.96 psi as at 14.7 psi']=raised
def run(k):
    ed,gear,atm=k; a=atm*PSI; n='20.19e'; s={'p':0.,'rpm':2800.}; r=ED[ed]()
    st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+atm)*PSI,maf=B.volts(n,min(430.,.095*(s['p']+atm)*s['rpm']/60)),speed=SPEED[gear]*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=gear,force={**B.HEALTHY_NET,0x6354:90.,0x6898:a,0x689C:a},**({'rom':r} if r else {})); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(45000); t0=c.t; duty=[75.]; L=[]
    def each(_,t):
        if t%10: return
        duty.append(c.f(0x5C98)); duty[:]=duty[-8:]; s['rpm']=min(TOP[gear],s['rpm']+RAMP[gear]/100); goal=max(6.,B.at(B.HOLD,s['rpm'])+.55*(duty[0]-60))
        if c.b(0x7D80): goal=0.
        s['p']+=max(-30.,min(B.at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4)); L.append(((t-t0)/1000,s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.b(0x7D80),c.f(0x5CB4)))
    c.drive({3:7000,4:10000,5:11000}[gear],each); cut=next((x for x in L if x[5]),None); hi=max(L,key=lambda x:x[2])
    return k,dict(top=round(hi[2],1),absolute=round(hi[2]+atm,1),target=round(max(x[3] for x in L),1),cut=cut and (round(cut[0],1),round(cut[1]),round(cut[2],1)),codes=sorted({q for t,q in c.said(t0)}))
if __name__=='__main__':
    J=[(e,g,a) for e in ED for g in(3,4,5) for a in(14.4,13.3,12.9,12.2)]
    print('edit, gear, outside psi | highest boost psi, psi absolute, highest target, first cut (s, rpm, psi), codes')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for k,r in p.imap(run,J,1): print(*k,'|',', '.join('%s %s'%x for x in r.items()),flush=True)
