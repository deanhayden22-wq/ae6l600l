#!/usr/bin/env python3
"""Row 394: the staged 20.19f (owner's note of 2026-12-11 in docs/tune-state.md; not built, not flashed) made in memory from 20.19e and run in the whole program against 20.19e.
Base timing down 0.35 to 0.70 degrees in eight cells of all four maps, 20.19c's cam at 1600 to 2200 rpm x load 1.0 to 1.3, one wastegate duty cell.  Nothing in rom/ is changed."""
import os,struct,subprocess,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,rom_checksum,whole_car as W,check_tune
from emu_knock_whole_program import volts
M=W.M; D=defs.load(); E,C=M.ROMS['20.19e'],M.ROMS['20.19c']; BASE=(0xD4714,0xD48D4,0xD4A94,0xD4C54); CAM=(0xDA96C,0xDAC34)
T={(3000,.94):20.08,(3300,.94):20.08,(3700,.94):20.78,(3000,1.2):14.45,(3300,1.2):14.46,(3700,1.2):15.16,(3300,1.44):14.10,(3700,1.44):14.81}
K={1600:(12.96,11.92,12.29,12.79),1900:(12.73,10.00,10.75,11.75),2200:(12.50,10.00,10.75,11.75)}
BY={t.address:t for t in D.tables}
def cell(t,r,y,x):
    X=t.x_axis.read(r); Y=t.y_axis.read(r); i=min(range(len(X)),key=lambda k:abs(X[k]-x)); j=min(range(len(Y)),key=lambda k:abs(Y[k]-y)); assert abs(X[i]-x)<.02 and abs(Y[j]-y)<1; return j*len(X)+i
def make():
    r=bytearray(E); off=[]
    for a in BASE:
        for (y,x),v in T.items(): n=cell(BY[a],E,y,x); q=(v+20)/.3515625; off.append(abs(q-round(q))*.3515625); r[a+n]=round(q)
    for a in CAM:
        for y,vs in K.items():
            for x,v in zip((1.,1.1,1.2,1.3),vs): n=a+2*cell(BY[a],E,y,x); q=round(v/.0054931640625); struct.pack_into('>H',r,n,q); o=struct.unpack_from('>H',C,n)[0]; off.append(abs(o-q)*.0055)
    a=0xC1150; n=a+2*cell(BY[a],E,6400,0); struct.pack_into('>H',r,n,round(30/.00390625)); return bytes(rom_checksum.fix(r)),max(off)
F,OFF=make(); M.ROMS['20.19f staged']=F; N=('20.19e','20.19f staged')
OLD=subprocess.run(['git','show','51b41f8:rom/AE5L600L 20g rev 20.19e.bin'],cwd=H,capture_output=True,check=True).stdout; M.ROMS['20.19e of 22 Nov']=OLD      # what the car was flashed with first; rom/ now holds the file of 29 November
OUT={'timing':0x7E90,'cam':0x9244,'exhaust cam':0x9258,'mixture':0x7310,'load':0x63F8,'pulse':0x7D94,'duty':0x5C98,'boost target':0x5CA4,'plate':0x8CE0,'torque':0x8558,'iam':0x3234}
SP=[(r,l) for r in(1400,1700,2000,2300,2800,3100,3300,3500,3900,4300) for l in(.8,.94,1.03,1.12,1.2,1.35,1.5,1.8)]
def hold(k):
    n,(r,l)=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=volts(n,l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:25.,0x971C:0,0x9704:0}); c.drive(9000); return k,{q:c.f(a) for q,a in OUT.items()},[x for _,x in c.said(0)],dict(c.e.bad)
def high(k):
    n,ped=k; c=W.Car(n,dict(rpm=6400.,speed=128.,pedal=ped,map=500.,maf=volts(n,60.)),gear=3,force={0x6354:0.,0x6350:88.,0x6364:25.,0x971C:0,0x9704:0}); c.drive(5000); return k,c.f(0x8558),c.f(0x5C98),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    with Pool(11) as p: Z=p.map(job,[(hold,(n,s)) for n in N for s in SP]+[(high,(n,q)) for n in N+('20.19e of 22 Nov',) for q in(.95,1.05,1.2,1.3,1.6,2.6)],4)
    R={z[0]:z[1:] for f,z in Z if f=='hold'}; G={z[0]:z[1:] for f,z in Z if f=='high'}; d=lambda s,q:R[N[1],s][0][q]-R[N[0],s][0][q]
    print('bytes changed without the checksum:',sum(a!=b for a,b in zip(E[:0xFFB00],F[:0xFFB00])),'| written numbers off the staged ones by %.3f at most'%OFF)
    for q in('timing','cam'):
        L=(.8,.94,1.03,1.12,1.2,1.35,1.5,1.8); print(q,'20.19f less 20.19e | load',*L); [print('   %d |'%r,' '.join('%+5.2f'%d((r,l),q) for l in L)) for r in sorted({s[0] for s in SP})]
    print('timing at 3300 rpm, load .94 1.03 1.12 1.2 |',*['%s: %s |'%(n,' '.join('%.2f'%R[n,(3300,l)][0]['timing'] for l in(.94,1.03,1.12,1.2))) for n in N])
    w={q:max(abs(d(s,q)) for s in SP) for q in OUT}; print('largest difference:',', '.join('%s %.3g'%x for x in w.items()))
    print('6400 rpm: pedal V, torque request, duty 19e, 19f, 19e of 22 Nov |',' '.join('%.2f %.0f %.1f %.1f %.1f;'%(q,G[N[0],q][0],G[N[0],q][1],G[N[1],q][1],G['20.19e of 22 Nov',q][1]) for q in(.95,1.05,1.2,1.3,1.6,2.6)))
    dif=lambda a:[i for i in range(0xFFB00) if a[i]!=F[i]]; J=[t for t in D.tables if t.address==0xD5AC4][0]; done=E[0xC12B8:0xC12BA]==F[0xC12B8:0xC12BA] and J.y_axis.read(E)==BY[0xD5904].y_axis.read(E)
    print('check_tune:'); [print('  ',*x) for x in check_tune.check(F,E)]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('F0',not any(r[-1] for r in list(R.values())+list(G.values())) and OFF<.36,'every function ran; each staged number is a value the table can hold, within one step')
    say('F1',all(-.75<d(s,'timing')<.05 for s in SP) and min(d(s,'timing') for s in SP)<-.55,'timing goes down by %.2f at most and nowhere up'%-min(d(s,'timing') for s in SP))
    say('F2',min(d(s,'cam') for s in SP)<-2.5 and all(abs(d(s,'cam'))<.02 for s in SP if s[0]>=2800 or s[1]<=.8),'cam goes down by %.1f at most, only below 2500 rpm and from load 0.9'%-min(d(s,'cam') for s in SP))
    say('F3',all(w[q]<(.6 if q=='pulse' else .05) for q in OUT if q not in('timing','cam')),'mixture, load, pulse, boost, throttle, exhaust cam: the same'); say('F4',len({tuple(R[n,s][1]) for n in N for s in SP})==1,'no code more or less')
    say('F5',done and dif(E)!=dif(OLD) and J.y_axis.read(OLD)!=BY[0xD5904].y_axis.read(OLD),'the wastegate cell and the knock advance axis are already in the 20.19e file of 29 November, not in the one of 22 November (%d bytes apart)'%sum(a!=b for a,b in zip(E[:0xFFB00],OLD)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
