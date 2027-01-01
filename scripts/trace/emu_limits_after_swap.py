#!/usr/bin/env python3
"""Row 348: 1000 cc/min injectors (worksheet copy of item 518) and boost going up: which limit comes first?
Load per psi from the 20.19c / 20.19e raw logs (not in the repo), then the whole program held at each engine speed and boost.  Air at 80 F, 14.4 psi outside."""
import glob,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,whole_car as W,airflow_curve_in_logs as A,emu_injector_swap_whole_program as SW,emu_boost_for_the_injectors as B
M.ROMS['swap']=SW.swap('f124'); W.M.ROMS['swap']=M.ROMS['swap']
RPM=(4000,4800,5200,5600,6000,6400); PSI=(16.,20.,21.5,22.6,24.,26.); ATM=14.4; X,Y=A.curve()
def volts(g):
    i=next((i for i in range(len(Y)-1) if Y[i]<=g<Y[i+1]),None); return 4.97 if i is None else X[i]+(X[i+1]-X[i])*(g-Y[i])/(Y[i+1]-Y[i])
def read(f):
    import csv
    o=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: rpm,maf,mp,atm,iat=[float(r[k]) for k in('RPM','MAF','MAP','ATM(psi)','IAT')]
        except Exception: continue
        if rpm>3700 and mp-atm>9: o.append((rpm,60*maf/rpm/mp*((iat-32)/1.8+273)/300))
    return o
def one(k):
    n,rpm,psi,load=k; g=load*rpm/60; c=W.Car(n,dict(rpm=float(rpm),speed=rpm/35.,pedal=3.6,map=(psi+ATM)*51.715,maf=volts(g)),gear=4,force={0x971C:0,0x9704:0}); cut=[0]
    def e(cc,t): cut[0]|=cc.b(0x7D80)
    c.drive(2500,e); w=[c.f(0x7D94+4*i)/(1.2e8/rpm)*100 for i in range(4)]
    return k,g,c.f(0x63F8),max(w),14.7/c.f(0x7310),c.f(0x7E90),c.f(0x5C98),c.b(0x9707),cut[0],sorted({x[1] for x in c.said(0)}),dict(c.e.bad)
if __name__=='__main__':
    with Pool(9) as p:
        L=[x for v in p.map(read,glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True),1) for x in v]
        K={r:st.median(x[1] for x in L if abs(x[0]-r)<200) for r in RPM}; N={r:sum(abs(x[0]-r)<200 for x in L) for r in RPM}
        Z=p.map(one,[(n,r,b,K[r]*(b+ATM)) for n in('20.19e','swap') for r in RPM for b in PSI],1)
    Z={z[0][:3]:z[1:] for z in Z}
    lim=lambda load,r: load/K[r]-ATM
    print('boost (psi) at which each limit is reached: rpm, rows, load per psi | load 4.0 (last column) | 440.6 g/s (end of the airflow curve) | 475 g/s limit | P0108 | sensor at 5 V | boost cut')
    for r in RPM: print('   %d %d %.4f | %.1f | %.1f | %.1f | 22.1 | 27.3 | 25.6'%(r,N[r],K[r],lim(4,r),lim(440.6*60/r,r),lim(475*60/r,r)))
    for n in('20.19e','swap'):
        print(n,'| rpm: per boost %s: g/s, widest injector %% open, AFR asked, timing, duty, MAP code, cut'%(PSI,))
        for r in RPM: print('   %d'%r,*['| %.0f %.0f%% %.1f %.1f %.0f%s%s'%(z[0],z[2],z[3],z[4],z[5],' P' if z[6] else '',' cut' if z[7] else '') for z in(Z[n,r,b] for b in PSI)])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('L0',not any(z[9] for z in Z.values()),'every function ran')
    say('L1',all(('P0108' in z[8])==(k[2]>22.1)==bool(z[6]) for k,z in Z.items()),'P0108 comes at every speed over 22.1 psi and at none below; duty is then 0 and no fuel is cut')
    w=max(z[2] for k,z in Z.items() if k[0]=='swap' and k[2]<22.1); t=max(z[2] for k,z in Z.items() if k[0]=='20.19e' and k[2]<22.1); say('L2',w<70 and t>105,'up to 21.5 psi: 1000 cc injectors %.0f %% open at most, today\'s %.0f %%; 90 %% would need about %.0f cc'%(w,t,550.7*t/90))
    say('L3',all(abs(Z['swap',r,b][j]-Z['20.19e',r,b][j])<(.05,.05)[j==3] for r in RPM for b in PSI for j in(3,4)),'mixture asked and timing are the same with both')
    say('L4',min(min(lim(4,r),lim(440.6*60/r,r)) for r in RPM)>25 and max(z[1] for z in Z.values())<4.35,'last map column from %.1f psi, end of the airflow curve from %.1f psi: both behind P0108'%(min(lim(4,r) for r in RPM),min(lim(440.6*60/r,r) for r in RPM)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
