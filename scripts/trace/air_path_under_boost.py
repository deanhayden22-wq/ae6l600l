#!/usr/bin/env python3
"""Row 573: the path that lets 1.5 g/s past the throttle at idle (items 752, 958), in a pull.
air_path_under_boost.py holes    how much goes back through it at boost, by where its other end is (round-hole flow, no ROM)
air_path_under_boost.py model    what the mixture does in the whole program of 20.19e and 20.19g if that air is lost after the airflow sensor, or comes back before the turbo
air_path_under_boost.py logs     airflow at the same rpm and pressure by drive, in vacuum and in boost, against July and August (raw logs, not in the repo).  Boost minus vacuum of the same drive cancels weather and sensor: air lost in boost must show there as a plus"""
import collections,os,statistics as st,sys
from math import sqrt
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
ATM=99.; IDLE=34.; PSI=6.895
def flow(a,hi,lo):
    """g/s through an area a (m2, flow factor included) from hi to lo kPa at 300 K"""
    if hi<=lo: return 0.
    r=max(.528,lo/hi); return a*hi*1000/sqrt(287*300)*sqrt(7*(r**1.4286-r**1.7143))*1000
def area(g): return g/flow(1.,ATM,IDLE)
BOOST=(('cruise, 8 psi absolute',8),('no boost, 14.4',14.4),('5 psi boost',19.4),('10 psi',24.4),('15 psi',29.4),('18 psi',32.4))
def holes():
    for g in(1.2,1.6,1.8): print('%.1f g/s at idle = a hole of %.1f mm (flow factor 0.6)'%(g,2000*sqrt(area(g)/.6/3.1416)))
    print('intake pressure | other end at outside or inlet pressure: g/s forward (+) or back (-) for 1.2, 1.6, 1.8 at idle | other end in the intercooler pipe, 1 psi above the manifold, 1.6 at idle')
    for n,p in BOOST:
        k=p*PSI; print('%-24s| %s | %+.1f'%(n,', '.join('%+.1f'%(flow(area(g),ATM,k)-flow(area(g),k,ATM)) for g in(1.2,1.6,1.8)),flow(area(1.6),max(ATM,k+PSI),k)))
def model(k):
    import emu_fuel_learning_maf as F
    rev,rpm,load,lost=k; c=F.Fuel(rev,4000,.65).warm(); c.run(4000)
    w=F.Fuel.where
    def where(r,l): x=w(c,r,l); x['maf']=F.volts(rev,l*r/60+lost); return x
    c.where=where; c.go(rpm,load); c.run(3000); return k,c.out,14.7/c.f(0x7310),c.f(0x63F8),c.f(0x7E90)
def one(x):
    import drive_by_drive as D
    d,F=x; o=collections.defaultdict(list)
    for f in F:
        last=None
        for r in D.rows(f,('time','RPM','MAF','MAP','ATM(psi)','ECT','Throttle')):
            if r is None: last=None; continue
            t,rpm,g,mp,atm,e,thr=r
            if last and 0<t-last[0]<.3 and abs(rpm-last[1])<60 and abs(mp-last[2])<.35 and e>160 and rpm>1750 and mp>5: o[round(rpm/500)*500,round(mp/1.5)].append(g)
            last=(t,rpm,mp)
    return d,{k:(st.median(v),len(v)) for k,v in o.items() if len(v)>=8}
ZONE=(('vacuum, 6 to 12 psi absolute',6,12),('12 to 16',12,16),('16 to 21',16,21),('21 to 36',21,36))
def logs():
    import leak_in_logs as K
    with Pool(4) as p: R=p.map(one,K.files(),1)
    base=collections.defaultdict(list)
    for d,o in R:
        if d.split(' ')[0] in('7-26','7-29','8-2','8-4','8-8','8-14','8-22'): [base[k].append(v) for k,v in o.items()]
    mid={k:(st.median(x[0] for x in v),len(v)) for k,v in base.items() if len(v)>=2}
    print('cells of rpm and pressure in July and August:',len(mid)); print('drive | airflow against July and August at the same rpm and pressure, % (cells): '+' ; '.join(z[0] for z in ZONE)+' | over 16 psi minus vacuum: %, g/s')
    for d,o in R:
        q=[[(100*(v[0]/mid[k][0]-1),v[0]-mid[k][0],mid[k][0]) for k,v in o.items() if k in mid and lo<=k[1]*1.5<hi] for _,lo,hi in ZONE]
        b=q[2]+q[3]; v=q[0]
        if len(v)<3: continue
        m=st.median(x[0] for x in v); ex=[x[0]-m for x in b]; eg=[x[1]-m/100*x[2] for x in b]
        print(d,'|',' ; '.join('%+.1f (%d)'%(st.median(x[0] for x in y),len(y)) if len(y)>=3 else '-' for y in q),'| %+.1f %%, %+.1f g/s (%d cells)'%(st.median(ex),st.median(eg),len(b)) if len(b)>=4 else '| -')
if __name__=='__main__':
    w=sys.argv[1]
    if w=='holes': holes()
    if w=='logs': logs()
    if w=='model':
        J=[(r,n,l,x) for r in('20.19e','20.19g') for n,l in((3000,1.9),(4500,2.4),(6000,2.3)) for x in(0.,2.9,3.6)]
        with Pool(6) as p: R={k:v for k,*v in p.imap_unordered(model,J,1)}
        print('tune, rpm, true load, g/s lost after the sensor | true lambda | fuel base AFR | load the ECU sees | timing')
        for k in J: print(*k,'| %.3f | %.2f | %.3f | %.1f'%tuple(R[k]),'| %+.1f %% fuel'%(100*(R[k[:3]+(0.,)][0]/R[k][0]-1)))
