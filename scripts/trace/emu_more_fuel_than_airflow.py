#!/usr/bin/env python3
"""Row 423: item 602 saw injector time go up by 6.1 to 7.6 % for an airflow signal 6 % high.  The factors of the pulse formula (item 115) read out at the same nine points, signal right and 6 % high:
pulse = mixture [7310+4j] x load [63F8] x Injector Flow Scaling x (AFC [76D4] + AFL [7878] + [7AE4]) x "Per Injector Pulse Width Compensation" [7B6C+4j] x small-pulse factor [7BC4], so the log of the change is a sum.
Proof the other way round: with the four compensation tables made flat in memory the surplus has to go.  20.19e; nothing in rom/ is changed."""
import math,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import numpy as np,defs,rom_checksum,emu_staged_19f as F
W=F.W; M=F.M; PA=[(g,r) for g in(8.3,9.,10.) for r in(1500,2000,2500)]; FEW=[(8.3,1500),(8.3,2000),(10.,2500)]; E='20.19e'; rom=M.ROMS[E]
T=[t for t in defs.load().tables if t.name.startswith('Per Injector Pulse Width Compensation')]; T.sort(key=lambda t:t.name); assert len(T)==4
Z=bytearray(rom)
for t in T: n=len(t.x_axis.read(rom))*len(t.y_axis.read(rom)); Z[t.address:t.address+n]=b'\x80'*n                # 0x80 = 0 %
M.ROMS['flat']=bytes(rom_checksum.fix(Z)); assert all(abs(v)<1e-6 for t in T for row in t.read(M.ROMS['flat']) for v in row)
CELL=dict(load=0x63F8,afc=0x76D4,afl=0x7878,third=0x7AE4,small=0x7BC4)
def pt(k):
    n,g,r,x=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=1.6,map=250.+300*60*g/r,maf=F.volts(E,g*x)),force={0x6354:0.,0x6350:88.,0x6364:20.,0x971C:0,0x9704:0}); c.drive(9000)
    return k,{q:c.f(a) for q,a in CELL.items()},[[c.f(a+4*j) for j in range(4)] for a in(0x7310,0x7B6C,0x7D94)],dict(c.e.bad)
ln=lambda a,b:100*math.log(b/a)
if __name__=='__main__':
    with Pool(4) as p: R={z[0]:z[1:] for z in p.map(pt,[(n,g,r,x) for n,P in((E,PA),('flat',FEW)) for g,r in P for x in(1.,1.06)],1)}
    print('true g/s, rpm | injector time cylinder 1, us | change in %: load, mixture, AFC + AFL, compensation, small pulse | sum, measured | compensation of cylinders 1 to 4'); D=[]
    for g,r in PA:
        a,b=R[E,g,r,1.],R[E,g,r,1.06]; C=lambda v:v['afc']+v['afl']+v['third']; L=[ln(a[0]['load'],b[0]['load']),ln(a[1][0][0],b[1][0][0]),ln(C(a[0]),C(b[0])),ln(a[1][1][0],b[1][1][0]),ln(a[0]['small'],b[0]['small'])]; m=ln(a[1][2][0],b[1][2][0]); D.append((L,sum(L)-m,m))
        print('   %4.1f %d | %.0f > %.0f |'%(g,r,a[1][2][0],b[1][2][0]),' '.join('%+5.2f'%v for v in L),'| %+5.2f %+5.2f |'%(sum(L),m),' '.join('%+5.2f'%ln(x,y) for x,y in zip(a[1][1],b[1][1])))
    Y=[(ln(R['flat',g,r,1.][0]['load'],R['flat',g,r,1.06][0]['load']),ln(R['flat',g,r,1.][1][2][0],R['flat',g,r,1.06][1][2][0])) for g,r in FEW]; print('compensation made flat: load, injector time |',' '.join('%+.2f %+.2f;'%y for y in Y))
    t=T[0]; X=np.array(t.x_axis.read(rom)); R_=t.y_axis.read(rom); V=1+np.array([list(v) for v in t.read(rom)])/100; S=np.diff(np.log(V),axis=1)/np.diff(np.log(X)); q=[(S[j,i],R_[j],X[i],X[i+1]) for j in range(len(R_)) for i in range(len(X)-1) if 1200<=R_[j]<=4000]
    print('cylinder 1, 1200 to 4000 rpm: fuel that comes with 1 % more airflow, steepest places: '+', '.join('%.2f %% (%d rpm, %.1f to %.1f ms)'%(1+v[0],v[1],v[2],v[3]) for v in sorted(q)[-3:][::-1]+sorted(q)[:3]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('M0',not any(v[-1] for v in R.values()),'every function ran'); say('M1',all(abs(d[1])<.05 for d in D),'the factors add up to the measured change within 0.05 %')
    say('M2',all(abs(d[0][1])<.005 and abs(d[0][2])<.005 and abs(d[0][4])<.005 for d in D) and max(d[0][3] for d in D)>1,'all of the surplus is the per-injector compensation; mixture, trims and small-pulse factor do not move'); say('M3',all(abs(y[0]-y[1])<.05 for y in Y),'with flat compensation tables injector time follows load exactly')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
