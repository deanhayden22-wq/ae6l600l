#!/usr/bin/env python3
"""Row 418: the cam edit of the staged 20.19f (item 580) carried on to the rows 2500, 2800 and 3000 rpm: 20.19c's values, load columns 1.0 to 1.3, both intake cam maps.  Against 20.19f in the whole program: steady points, 35 C air.  A copy in memory; nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,rom_checksum,check_tune
W=F.W; M=F.M; ROWS=(2500,2800,3000); COL=(1.,1.1,1.2,1.3); r_=bytearray(F.F); CH=[]
for a in F.CAM:
    for y in ROWS:
        for x in COL:
            n=a+2*F.cell(F.BY[a],F.E,y,x); v=F.C[n:n+2]; CH.append((a,y,x,struct.unpack('>H',r_[n:n+2])[0]*.0054931640625,struct.unpack('>H',v)[0]*.0054931640625)); r_[n:n+2]=v
NEW=bytes(rom_checksum.fix(r_)); M.ROMS['cam to 3000']=NEW; N=('20.19f staged','cam to 3000','20.19c')
OUT=dict(cam=0x9244,timing=0x7E90,load=0x63F8,mixture=0x7310,pulse=0x7D94,torque=0x8558,plate=0x8CE0,boost=0x5CA4); SP=[(r,l) for r in(2200,2400,2600,2900,3100,3200,3350,3600) for l in(.9,1.,1.1,1.2,1.3,1.4)]
def pt(k):
    n,(r,l)=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=F.volts('20.19e',l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:35.,0x971C:0,0x9704:0}); c.drive(9000); return k,{q:c.f(a) for q,a in OUT.items()},dict(c.e.bad)
if __name__=='__main__':
    print('cells, both maps the same: '+', '.join('%d/%.1f %.2f > %.2f'%c[1:] for c in CH[:12]),'| maps alike:',[c[1:] for c in CH[:12]]==[c[1:] for c in CH[12:]])
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(pt,[(n,s) for n in N for s in SP],3)}
    print('cam at load',*['%.1f'%l for l in(.9,1.,1.1,1.2,1.3,1.4)],'| 20.19f / to 3000 / 20.19c')
    for r in(2200,2400,2600,2900,3100,3200,3350,3600): print('   %d |'%r,' '.join('%.1f/%.1f/%.1f'%tuple(R[n,(r,l)][0]['cam'] for n in N) for l in(.9,1.,1.1,1.2,1.3,1.4)))
    d={q:max(abs(R[N[1],s][0][q]-R[N[0],s][0][q]) for s in SP) for q in OUT}; print('largest change against 20.19f anywhere:',{q:round(v,4) for q,v in d.items()})
    new=sorted({k for _,k,_ in check_tune.check(NEW,F.E)}-{k for _,k,_ in check_tune.check(F.F,F.E)}); print('check_tune lines beyond those of 20.19f:',new or 'none')
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('E0',not any(v[-1] for v in R.values()),'every function ran'); say('E1',all(abs(R[N[1],(r,l)][0]['cam']-R['20.19c',(r,l)][0]['cam'])<.3 for r in(2600,2900) for l in(1.,1.1,1.2,1.3)),'at 2600 and 2900 rpm, load 1.0 to 1.3, the cam is that of 20.19c'); say('E2',d['timing']<.05 and d['load']<.002 and d['pulse']<2 and d['torque']<.5,'timing, load, fuel and torque stay'); say('E3',not new,'check_tune.py has nothing new to say')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
