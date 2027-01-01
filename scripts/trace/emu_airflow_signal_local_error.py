#!/usr/bin/env python3
"""Row 416: the airflow signal reads 6 % high at 1.5 to 1.7 V only (items 528, 594).  What does that do beside the mixture?  20.19e, steady, warm.
A: true airflow 8.3, 9 and 10 g/s, signal right or 6 % high: load, timing, cam, injector time.
B: true airflow 7, 9, 12, 16, 20 g/s, signal right, learned fuel [7878] at 0, -3 and -6 %: the cell from 6 to 23 g/s is one for all of them (item 116), so what is learned at 9 g/s is used at 20.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F
W=F.W; PA=[(g,r) for g in(8.3,9.,10.) for r in(1500,2000,2500)]; PB=[(7.,1500),(9.,1800),(12.,2000),(16.,2200),(20.,2400)]
def pt(k):
    t,g,r,x=k; sig=g*x if t=='A' else g; fo={0x6354:0.,0x6350:88.,0x6364:20.,0x971C:0,0x9704:0}
    if t=='B': fo[0x7878]=x
    c=W.Car('20.19e',dict(rpm=float(r),speed=r/35.,pedal=1.6,map=250.+300*60*g/r,maf=F.volts('20.19e',sig)),force=fo); c.drive(9000)
    return k,c.f(0x63F8),c.f(0x7E90),c.f(0x9244),c.f(0x7D94),c.f(0x7878),dict(c.e.bad)
if __name__=='__main__':
    J=[('A',g,r,x) for g,r in PA for x in(1.,1.06)]+[('B',g,r,x) for g,r in PB for x in(0.,-.03,-.06)]
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(pt,J,2)}
    print('A: true g/s, rpm, volts | load right > high | timing right > high | cam | injector time %'); D=[]
    for g,r in PA:
        a,b=R['A',g,r,1.],R['A',g,r,1.06]; D.append((100*(b[0]/a[0]-1),b[1]-a[1],b[2]-a[2],100*(b[3]/a[3]-1))); print('   %4.1f %d %.2f | %.3f > %.3f | %.2f > %.2f | %.1f > %.1f | %+.1f'%(g,r,F.volts('20.19e',g),a[0],b[0],a[1],b[1],a[2],b[2],D[-1][3]))
    print('B: true g/s, rpm | injector time against learned 0, at learned -3 % and -6 %'); E=[]
    for g,r in PB: E.append([100*(R['B',g,r,x][3]/R['B',g,r,0.][3]-1) for x in(-.03,-.06)]); print('   %4.1f %d | %+.1f %+.1f'%(g,r,*E[-1]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('A0',not any(v[-1] for v in R.values()),'every function ran'); say('A1',all(4<d[0]<7 and 4<d[3]<8 for d in D),'load and fuel go up with the signal, 6 to 8 % (first expected at most 7.5)'); say('A2',all(abs(d[1])<1.5 for d in D),'timing moves by less than 1.5 degrees')
    say('A3',all(-4<e[0]<-2 and -7.5<e[1]<-4.5 for e in E),'learned fuel acts alike from 7 to 20 g/s'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
