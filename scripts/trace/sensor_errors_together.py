#!/usr/bin/env python3
"""Row 537: small sensor errors that come together, all in the bad direction (lean and early timing) or all in the good one, at full pedal.  Whole program of 20.19e; each run warms up 45 s.
Airflow +-3 %, intake air +-5 C, coolant +-5 C, outside pressure +-0.2 psi, pressure +-0.3 psi, battery +-0.3 V: each alone, then all together.  Fuel against the true air = injector time / air of the run without error; AFC and AFL are 0 here.   sensor_errors_together.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M
W,K=M.W,M.K; PSI=51.715
P={'3000 rpm, load 2.2':(3000,28.,2.2,100.,4),'4400 rpm, load 2.5':(4400,31.,2.5,150.,4),'6000 rpm, load 2.3':(6000,31.,2.3,200.,4)}
E={'air':.03,'iat':5.,'ect':5.,'atm':.2,'map':.3,'bat':.3}; NAME=dict(air='airflow 3 %',iat='intake air 5 C',ect='coolant 5 C',atm='outside pressure 0.2 psi',map='pressure 0.3 psi',bat='battery 0.3 V')
def run(k):
    p,d=k; d=dict(d); r,psi,ld,kmh,g=P[p]; ect=90.+d.get('ect',0); atm=(14.4+d.get('atm',0))*PSI
    f={**M.WARM,0x6364:35.+d.get('iat',0),0x6350:ect,0x6354:ect,0x4144:ect,0x6898:atm,0x689C:atm,0x4130:14.+d.get('bat',0)}
    c=W.Car('20.19e',dict(rpm=float(r),speed=kmh,pedal=1.018+95/52.7,map=(psi+d.get('map',0))*PSI,maf=K.volts('20.19e',ld*r/60*(1+d.get('air',0)))),gear=g,force=f); c.drive(45000)
    return k,(c.f(0x7D84),c.f(0x7E90),c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x63F8))
if __name__=='__main__':
    J=[(p,()) for p in P]+[(p,((e,s*v),)) for p in P for e,v in E.items() for s in(1,-1)]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        R=dict(p.imap_unordered(run,J,1)); K2=[]
        for q in P:      # directions: lean = the sign with less fuel; early = the sign with more timing
            b=R[q,()]; sg=lambda i,hi:tuple((e,v*(1 if (R[q,((e,v),)][i]>R[q,((e,-v),)][i])==hi else -1)) for e,v in E.items() if abs(R[q,((e,v),)][i]-R[q,((e,-v),)][i])>1e-3*abs(b[i]))
            K2+=[(q,'all toward lean',sg(0,False)),(q,'all toward rich',sg(0,True)),(q,'all toward early timing',sg(1,True)),(q,'all toward late timing',sg(1,False))]
        R.update(dict(p.imap_unordered(run,sorted({(q,d) for q,_,d in K2}),1)))
    say=lambda q,d:'fuel %+.1f %%, timing %+.1f, boost target %+.2f psi, duty %+.1f'%(100*(R[q,d][0]/R[q,()][0]-1),*(R[q,d][i]-R[q,()][i] for i in(1,2,3)))
    for q in P:
        b=R[q,()]; print('\n%s: injector %.0f us, timing %.1f, boost target %.1f psi absolute, duty %.1f'%(q,*b[:4]))
        for e,v in E.items():
            for s in(1,-1): print('  %-26s %s'%(NAME[e]+(' high' if s>0 else ' low'),say(q,((e,s*v),))))
        for z,n,d in K2:
            if z==q: print('  %-26s %s | %s'%(n,say(q,d),', '.join(e+('+' if v>0 else '-') for e,v in d)))
