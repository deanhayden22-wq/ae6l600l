#!/usr/bin/env python3
"""Row 359: boost the present injectors can feed against the boost 20.19e asks for, intake air 10 to 110 F.
1 does load per psi follow the air temperature as the rule of item 519 says? raw logs, cold rows against warm rows at the same engine speed.  2 the feed limit from the logged injector time (way A of emu_boost_for_the_injectors.py).
3 target and duty limit of the whole program at that temperature.  4 what "Target Boost Compensation (IAT)" would have to be.  Needs the raw logs."""
import csv,glob,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_boost_for_the_injectors as J,emu_cold_air_boost as K
from emu_injector_time_per_cylinder import table
W,B,PSI,ATM,volts=K.W,K.B,K.PSI,K.ATM,K.volts
AIR=(10,20,30,40,50,80,110); C=lambda f:(f-32)/1.8; KEL=lambda f:C(f)+273; RPM=J.RPM
LOGS='/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv'
def rows(f):
    o=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: rpm,maf,mp,atm,iat=[float(r[k]) for k in('RPM','MAF','MAP','ATM(psi)','IAT')]
        except Exception: continue
        if 2600<rpm<5200 and mp-atm>4 and mp<atm+17.9: o.append((rpm,60*maf/rpm/mp,iat,mp-atm))
    return o
def ask(k):
    rpm,f=k; a=ATM*PSI; s=lambda p:dict(rpm=rpm,pedal=4.4,map=(p+ATM)*PSI,maf=volts('20.19e',min(400.,.095*(p+ATM)*rpm/60)),speed=.02*rpm)
    c=W.Car('20.19e',s(6.),gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6364:C(f),0x6898:a,0x689C:a}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(8000); g=c.f(0x5CA4)/PSI; c.state(s(max(0.,g-6))); c.drive(700)
    return k,c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x5CC4),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    L=sorted(glob.glob(LOGS,recursive=True))
    with Pool(11) as p: Z=p.map(job,[(ask,(float(r),f)) for r in RPM for f in AIR]+[(x,f) for f in L for x in(rows,J.read)],1)
    T={z[0]:z[1:] for n,z in Z if n=='ask'}; Q=[x for n,z in Z if n=='rows' for x in z]; A=[x for n,z in Z if n=='read' for x in z]
    print('1  load per psi absolute, boost 4 to 18 psi: rpm | cold rows (under 50 F), middle air F | warm rows (75 to 110 F), middle air F | cold over warm in the log | by the rule'); E=[]
    for r in range(2800,5200,400):
        c=[x for x in Q if abs(x[0]-r)<200 and x[2]<50]; w=[x for x in Q if abs(x[0]-r)<200 and 75<=x[2]<=110]
        if len(c)<15 or len(w)<15: print('   %d too few: %d cold, %d warm'%(r,len(c),len(w))); continue
        fc,fw=st.median(x[2] for x in c),st.median(x[2] for x in w); a=st.median(x[1] for x in c)/st.median(x[1] for x in w); b=KEL(fw)/KEL(fc); E.append(a/b-1); print('   %d | %d, %.0f | %d, %.0f | %.3f | %.3f'%(r,len(c),fc,len(w),fw,a,b))
    F={}
    for r in RPM:
        q=[x for x in A if abs(x[0]-r)<200 and x[4]>12]; h=lambda x:KEL(x[3])/290; m=st.median((x[7]-J.DEAD)*x[0]/1200/x[2]*h(x) for x in q); z=[(x[7]-J.DEAD)/(1+table('A',x[7]-J.DEAD,x[0])/100) for x in q]
        wide=st.median(max(1+table(c,y,x[0])/100 for c in 'BCD')/(1+table('A',y,x[0])/100) for x,y in zip(q,z)); F[r]={f:(100-J.DEAD*r/1200)/(m*wide*290/KEL(f))-ATM for f in AIR}
    print('2, 3  rpm | per air temperature F: boost psi the injectors feed / target of 20.19e / duty limit')
    for r in RPM: print('   %d |'%r,' | '.join('%dF %.1f / %.1f / %.0f'%(f,F[r][f],T[float(r),f][0],T[float(r),f][2]) for f in AIR))
    print('   over what they feed, psi (+ = too much):'); G={r:{f:T[float(r),f][0]-F[r][f] for f in AIR} for r in RPM}
    for r in RPM: print('   %d |'%r,' | '.join('%dF %+.1f'%(f,G[r][f]) for f in AIR))
    print('4  target x this, to stay at what they feed; now in the table'); N={f:min(1.,min(F[r][f]/T[float(r),80][0] for r in RPM)) for f in AIR}
    for f in AIR: print('   %dF | needed at 5600 %.2f, 6000 %.2f, 6400 %.2f | table %.2f'%(f,*[min(9.,F[r][f]/T[float(r),80][0]) for r in(5600,6000,6400)],K.table('20.19e','target',C(f))))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('F0',not any(t[3] for t in T.values()),'every function ran')
    say('F1',E and abs(st.median(E))<.03,'the log follows the temperature rule within %.1f %% (middle of %d engine speeds; %s)'%(100*abs(st.median(E)) if E else 9,len(E),' '.join('%+.1f'%(100*e) for e in E)))
    say('F2',all(G[6000][f]>G[6000][80] for f in(10,20,30,40)),'at 6000 rpm the target is %.1f psi too high at 80 F, %.1f at 30 F, %.1f at 10 F'%tuple(G[6000][f] for f in(80,30,10)))
    say('F3',all(G[5200][f]<-1 for f in AIR) and all(G[r][30]==max(G[r].values()) and G[r][30]>1.5 for r in(5600,6000,6400)),'5200 rpm has room at every temperature; from 5600 rpm the worst temperature is 30 F: %+.1f, %+.1f, %+.1f psi'%tuple(G[r][30] for r in(5600,6000,6400)))
    say('F4',abs(T[6000.,30][0]-T[6000.,80][0])<.3 and T[6000.,10][0]<T[6000.,80][0]-1,'the target itself: %.1f psi at 80 F, %.1f at 30 F, %.1f at 10 F'%tuple(T[6000.,f][0] for f in(80,30,10)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
