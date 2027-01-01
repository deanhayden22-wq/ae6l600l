#!/usr/bin/env python3
"""Row 382: 20.19e with the intake cam cells it changed from 20.19c put back (a) all, (b) only at load 0.95 to 1.35 and 1500 to 3600 rpm, in both cam maps; copies in memory.  What moves in the whole program besides the cam target?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,rom_checksum,whole_car as W,check_tune
from emu_knock_whole_program import volts
M=W.M; D=defs.load(); N=('Cruise','Non-Cruise'); A,B=M.ROMS['20.19c'],M.ROMS['20.19e']
def make(part):
    r=bytearray(B); n=0
    for c in N:
        t=D.get('Intake Cam Advance Angle %s (AVCS)'%c); X=t.x_axis.read(B); Y=t.y_axis.read(B)
        for j,y in enumerate(Y):
            for i,x in enumerate(X):
                o=t.address+2*(j*len(X)+i)
                if r[o:o+2]!=A[o:o+2] and (not part or (.95<=x<=1.35 and 1500<=y<=3600)): r[o:o+2]=A[o:o+2]; n+=1
    return bytes(rom_checksum.fix(r)),n
Q={'all back':make(0),'part back':make(1)}; [M.ROMS.__setitem__(k,v[0]) for k,v in Q.items()]
C=('20.19e','all back','part back'); SP=[(r,l) for r in(1700,2200,2800,3400) for l in(.8,1.,1.1,1.2,1.5)]
OUT={'cam':0x9244,'timing':0x7E90,'mixture':0x7310,'load':0x63F8,'duty':0x5C98,'boost target':0x5CA4,'plate':0x8CE0,'pulse':0x7D94,'exhaust cam':0x9258,'torque':0x8558}
def hold(k):
    n,(r,l)=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=volts(n,l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:38.,0x971C:0,0x9704:0}); c.drive(9000); return k,{q:c.f(a) for q,a in OUT.items()},[x for _,x in c.said(0)],dict(c.e.bad)
if __name__=='__main__':
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(hold,[(n,s) for n in C for s in SP],1)}
    print('cells put back in the two maps together: all %d, part %d'%(Q['all back'][1],Q['part back'][1])); print('cam target | rpm load |',*C)
    for s in SP: print('   %d %.1f |'%s,' '.join('%5.1f'%R[n,s][0]['cam'] for n in C))
    w={n:{q:max(abs(R[n,s][0][q]-R['20.19e',s][0][q]) for s in SP) for q in OUT} for n in C[1:]}
    for n in C[1:]: print('largest difference to 20.19e over all points,',n+':',', '.join('%s %.3g'%x for x in w[n].items()))
    for n in C[1:]: print('check_tune on "%s":'%n,sorted({k for _,k,_ in check_tune.check(M.ROMS[n],B)}))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('M0',not any(r[2] for r in R.values()),'every function ran'); say('M1',all(w[n]['cam']>2 for n in w),'the cam target goes down by up to %.1f degrees'%w['all back']['cam'])
    say('M2',all(w[n][q]<(.6 if q=='pulse' else .05) for n in w for q in OUT if q!='cam'),'nothing else moves: timing, mixture, load, boost, throttle, injectors')
    say('M3',len({tuple(R[n,s][1]) for n in C for s in SP})==1,'no code more or less'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
