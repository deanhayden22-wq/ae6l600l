#!/usr/bin/env python3
"""Row 340: do the bumps of the airflow curve reach the injectors one for one?  Whole program, full airflow signal held at each curve voltage from 2.45 to 3.97 V, open loop; 20.19e and a copy in memory with the airflow values that fit the logs (airflow_curve_fit.py)."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M, whole_car as W, airflow_curve_in_logs as A, defs, rom_checksum
NEW={2.449:40.9,2.548:47.2,2.620:50.8,2.733:58.5,2.827:68.6,2.912:75.8,2.990:83.2,3.065:90.2,3.151:104.1,3.260:120.2,3.408:136.4,3.520:154.4,3.614:167.8,3.710:179.1,3.840:210.7,3.968:238.2}
def copy():
    r=bytearray(M.ROMS['20.19e']); X,Y=A.curve(); a=defs.load().get('MAF Sensor Scaling').address
    for i,x in enumerate(X):
        for v,g in NEW.items():
            if abs(x-v)<.0015: struct.pack_into('>f',r,a+4*i,g)
    rom_checksum.fix(r); return bytes(r)
M.ROMS['fitted']=copy()
def one(k):
    n,v=k; g=NEW[v]; rpm=min(6000.,max(2600.,g*60/1.9)); c=W.Car(n,{'rpm':rpm,'speed':rpm/35.,'pedal':3.6,'map':min(1700.,150+g*60/rpm*600),'maf':v},force={0x971C:0,0x9704:0}); [c.e.put(x,1,0) for x in(0x971C,0x9704)]; c.drive(4000); return k,c.f(0x7D94),c.f(0x63F8)*rpm/60,c.f(0x7310),dict(c.e.bad),c.f(0x7E90),c.f(0x5CA4)
if __name__=='__main__':
    X,Y=A.curve(); old={v:Y[min(range(len(X)),key=lambda i:abs(X[i]-v))] for v in NEW}
    with Pool(8) as p: R={k:x for k,*x in p.map(one,[(n,v) for n in('20.19e','fitted') for v in NEW],1)}
    print('volts | g/s 20.19e, fitted | airflow the program uses, 20.19e, fitted | pulse 20.19e, fitted us | pulse change %, curve change % | timing 20.19e, fitted | boost target [5CA4] 20.19e, fitted (raw, mmHg)'); d=[]
    for v in NEW:
        a,b=R['20.19e',v],R['fitted',v]; x=100*(b[0]*a[2]**-1*b[2]/a[0]-1); y=100*(NEW[v]/old[v]-1); d.append((x,y)); print('  %.3f | %6.1f %6.1f | %6.1f %6.1f | %6.0f %6.0f | %+5.1f %+5.1f | %5.1f %5.1f | %6.1f %6.1f'%(v,old[v],NEW[v],a[1],b[1],a[0],b[0],x,y,a[4],b[4],a[5],b[5]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('C0',not any(x[3] for x in R.values()),'every function ran')
    q=[R['20.19e',v][1]/old[v] for v in NEW]
    say('C1',all(-.005<x-1<.035 for x in q) and sum(abs(x-1)<.005 for x in q)>=13,'the program uses the curve as the editor shows it, plus 2.8 % at 2600 rpm ("Engine Load Compensation (MP)", item 521)')
    say('C2',max(abs(x-y) for x,y in d)<1.3 and all(x*y>=0 or abs(y)<.1 for x,y in d),'a change of the curve changes the fuel by about the same share, %.1f points more at most (command taken out)'%max(abs(x)-abs(y) for x,y in d))
    t=[R['fitted',v][4]-R['20.19e',v][4] for v in NEW]; say('C3',max(map(abs,t))<1.6 and all(abs(R['fitted',v][5]-R['20.19e',v][5])<1 for v in NEW),'timing moves by %+.1f to %+.1f degrees with the load, the boost target does not move'%(min(t),max(t)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
