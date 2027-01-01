#!/usr/bin/env python3
"""Row 421: 20.19g takes the cam back at 1600 to 2200 rpm and leaves 2500 rpm up, so the target climbs by 4 degrees in 300 rpm at load 1.1.  The whole program driven through it with the cam model of item 476,
20.19g against the same file with the two cam maps of 20.19f (no step): load held, rpm rising as fast as the logs show in each gear (scripts/trace/cam_step_in_logs.py).  VMAX 20 makes the model cam about as late as the real one (0.24 s).
Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,rom_checksum,emu_cam_whole_program as CW
M=CW.W.M; CAM=(0xDA96C,0xDAC34); G=M.ROMS['20.19g']; BY={t.address:t for t in defs.load().tables}; SIZE=2*len(BY[CAM[0]].x_axis.read(G))*len(BY[CAM[0]].y_axis.read(G)); assert CAM[0]+SIZE<=CAM[1]
r=bytearray(G)
for a in CAM: r[a:a+SIZE]=M.ROMS['20.19f'][a:a+SIZE]
M.ROMS['g, cam of f']=bytes(rom_checksum.fix(r)); N=('20.19g','g, cam of f')
OUT=dict(timing=0x7E90,load=0x63F8,mixture=0x7310,pulse=0x7D94,torque=0x8558,boost=0x5CA4,wgdc=0x5C98)
CASES=(('1st',1170.,1.1),('2nd',456.,1.1),('3rd',319.,1.2),('4th',157.,1.1))       # gear the rate stands for, rpm a second, load
def run(k):
    n,(g,rate,load)=k; c=CW.Cam(n,rpm=1900.,load=load,VMAX=20.,true=40.); c.run(13000); c.go(1900.,load); c.run(4000); t0=c.t; o=[]; T=int(1300/rate*1000)
    def e(cc,t):
        x=t-t0
        if x%20==0: c.go(min(3200.,1900+rate*x/1000),load)
        if x%50==0: o.append((round(1900+rate*x/1000),c.f(0x9244),c.adv[0],c.b(0x9128),c.f(0x91C4))+tuple(c.f(a) for a in OUT.values()))
    c.run(T,e); return k,o,[x[1] for x in c.said(t0)],dict(c.e.bad)
if __name__=='__main__':
    for a in CAM: print('%06X: %d cells differ between 20.19g and 20.19f'%(a,sum(G[a+i:a+i+2]!=M.ROMS['20.19f'][a+i:a+i+2] for i in range(0,SIZE,2))))
    with Pool(4) as p: R={z[0]:z[1:] for z in p.map(run,[(n,c) for c in CASES for n in N],1)}
    D=[]; w=[]
    for c in CASES:
        a,b=R[N[0],c][0],R[N[1],c][0]; print('%s, %d rpm/s, load %.1f: rpm | target, cam with the step | without'%c)
        for x,y in zip(a,b):
            if any(0<=x[0]-q<c[1]*.05 for q in(2000,2200,2350,2500,2600,2800,3100)): print('   %5d | %5.2f %5.2f | %5.2f %5.2f'%(x[0],x[1],x[2],y[1],y[2]))
        D.append({q:max(abs(x[5+i]-y[5+i]) for x,y in zip(a,b)) for i,q in enumerate(OUT)}); w.append((max(x[1]-x[2] for x in a),max(x[1]-x[2] for x in b),max(x[4] for x in a))); print('   furthest behind: %.1f with the step, %.1f without; highest valve duty %.1f (the program gives up after 7 s above 56)'%w[-1]); print('   largest difference:',{q:round(v,3) for q,v in D[-1].items()})
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('S0',not any(v[2] for v in R.values()),'every function ran'); say('S1',all(d['timing']<.05 and d['load']<.002 and d['mixture']<.001 and d['pulse']<2 for d in D),'timing, load, mixture and injector time are the same with and without the step')
    say('S2',not any(x[3] for v in R.values() for x in v[0]),'the cam is never given up (latch [9128] stays 0)'); say('S3',not any(v[1] for v in R.values()),'no code'); say('S4',max(x[0] for x in w)<6,'the cam is at most %.1f degrees behind'%max(x[0] for x in w))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
