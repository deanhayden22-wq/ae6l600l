#!/usr/bin/env python3
"""Row 1604: what [76D8], [76DC] and [94B4] of the front sensor test stand for.  The fuel routine 0x031D1E (with 0x032204), the snapshot 0x067A00 (its callees left out) and the side routine 0x069B10 run one after the other.
  T1  both phases, three centres: [76D8] = centre, [76DC] = centre +- table, [94B4], and the closed-loop factor that goes to the injectors
  T2  the sensor reading [653C] moved from 0.8 to 1.2: [76D8], [76DC] and [94B4] do not move
  T3  test off: [76DC] = 1.0        T4  same in stock, 20.19e, 20.19g
  T5  where the centre [93E4] comes from: 0x069856 with closed loop on, off, and with the test running"""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_front_sensor_test as F, emu_requested_torque as T
ok=[]
def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
def snap(m):
    """the copies 0x067A00 makes at 0x067A34..0x067A42, done by running it with every callee stubbed"""
    for a in (0x317C,0x3190,0x582AC): m.e.stub(a,r0=0)
    m.f(0x950C,-9.); m.f(0x9510,-9.); m.call(0x67A00)
def run(shift,phase,lam=1.,on=1,rom=None):
    F.C=rom or T.REAL; m=F.M()
    for a in range(0x7480,0x7720,4): m.e.write(F.A(a),4,0)
    for a,v in((0x653C,lam),(0x6544,lam),(0x77C8,1.),(0x63C4,20.),(0x6624,2500.),(0x7494,5.),(0x7714,.75),(0x7710,1.25),(0x93E4,1.),(0x9418,shift)): m.f(a,v)
    for a,v in((0x7448,1),(0x94B9,0),(0x94B1,on),(0x94B3,phase)): m.b(a,v)
    m.b(0x7701,1-phase)
    for _ in range(3): m.call(0x31D1E)
    a=[round(m.gf(x),4) for x in(0x76D8,0x76DC,0x76D4)]
    snap(m); c=[round(m.gf(x),4) for x in(0x9510,0x950C)]; m.b(0x94B1,on); m.call(0x69B10); return a+c+[m.g(0x94B4)]
def centre(afc,old=1.,cl=1,on=0,n=1):
    F.C=T.REAL; m=F.M(); m.f(0x76D4,afc); m.f(0x77C8,1.); m.f(0x93E4,old); m.w(0x67EC,60000); m.b(0x7449,cl); m.b(0x94B1,on)
    for a in(0x94B9,0x94B0): m.b(a,0)
    for _ in range(n): m.call(0x69856)
    return round(m.gf(0x93E4),4)
if __name__=='__main__':
    R={(s,p):run(s,p) for s in(0.,.02,-.02) for p in(0,1)}
    print('shift [9418], phase [94B3] | [76D8], [76DC], AFC factor [76D4] | copies [9510], [950C] | [94B4]')
    for k,r in R.items(): print(*k,'|',*r[:3],'|',*r[3:5],'|',r[5])
    say('T1',all(abs(r[0]-1-s)<.001 and abs(r[1]-r[0]-(-.03 if p else .03))<.001 and abs(r[2]-r[1])<.011 and r[3:5]==r[:2] and r[5]==p for (s,p),r in R.items()),'[76D8] is the middle, [76DC] the commanded step, 3 % above it in phase 0 and below it in phase 1; [94B4] = 1 is the half with less fuel')
    L=[run(0.,p,l) for p in(0,1) for l in(.8,1.2)]; print('sensor lambda .8 and 1.2, phase 0 then 1:',*L)
    say('T2',L[0][:2]==L[1][:2] and L[2][:2]==L[3][:2] and [x[5] for x in L]==[0,0,1,1],'the sensor reading moves none of them')
    o=run(.02,1,on=0); say('T3',o[1]==1.,'test off: step value %.2f, middle %.2f'%(o[1],o[0]))
    B=[[run(.02,p,rom=x) for p in(0,1)] for x in(T.STOCK,T.REAL,T.REV_E,open(os.path.join(H,'../../rom/AE5L600L 20g rev 20.19g.bin'),'rb').read())]
    say('T4',all(b==B[0] for b in B),'same in stock, 20.19c, 20.19e, 20.19g')
    c=dict(free=[centre(x) for x in(.8,.95,1.0,1.06,1.3)],test=centre(1.06,old=1.02,on=1),nocl=centre(1.06,cl=0)); print('[93E4] after one pass, AFC .8 .95 1 1.06 1.3:',c['free'],'| test running, held 1.02:',c['test'],'| closed loop off:',c['nocl'])
    say('T5',c['free']==[.9,.95,1.,1.06,1.1] and c['test']==1.02 and c['nocl']==1.,'before the test the centre IS the AFC factor, limited to 0.9..1.1; held while the test runs; 1.0 without closed loop')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
