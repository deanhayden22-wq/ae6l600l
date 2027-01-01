#!/usr/bin/env python3
"""Row 371: the whole-program car has no cam pulses, heaters, network or tank sender, so the program stores codes in every run.  The same drive three ways:
  as is     the made-up car as most scripts use it
  net       with [971C] and [9704] held at 0 (HEALTHY_NET, as the boost scripts do)
  silent    the function that stores a code (0x09ED90) returns at once: no code is ever stored
Then copies of the file in memory whose code enable table 0x09A770 is 0 but for one code: which code does which?  What differs in fuel, timing, boost, cam, throttle and trims?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_boost_loop_whole_program as B,rom_checksum
from whole_ecu import code_name
W=B.W; N='20.19e'; PSI=B.PSI
OUT={'plate target %':0x8CE0,'torque request':0x8558,'timing':0x7E90,'knock advance':0x8258,'IAM':0x3234,'boost target':0x5CA4,'duty %':0x5C98,'cam target':0x9244,'mixture command':0x7310,'pulse us':0x7D94,'AFC':0x76D4,'AFL':0x7878,'load':0x63F8}
FLAG={'closed loop':0x7448,'fuel cut':0x7D80,'learning stopped':0x9709,'fine learning':0x3244}
STEP=[('idle',dict(rpm=850.,pedal=.9,map=250.,maf=B.volts(N,3.5),speed=0.),8000),('cruise',dict(rpm=2400.,pedal=1.5,map=480.,maf=B.volts(N,24.),speed=80.),14000),('load 1.3',dict(rpm=3000.,pedal=2.4,map=900.,maf=B.volts(N,65.),speed=90.),5000),
      ('full 4400',dict(rpm=4400.,pedal=4.4,map=32.4*PSI,maf=B.volts(N,225.),speed=100.),4000),('full 5600',dict(rpm=5600.,pedal=4.4,map=32.4*PSI,maf=B.volts(N,290.),speed=120.),3000),('lift',dict(rpm=3200.,pedal=.9,map=180.,maf=B.volts(N,8.),speed=95.),3000)]
EN=0x9A770; ROM=B.W.M.ROMS[N]; IDX={code_name(ROM,i):i for i in range(0xC4) if ROM[EN+i]}
def only(q):
    r=bytearray(ROM); r[EN:EN+0xC4]=bytes(0xC4)
    if q!='none': r[EN+IDX[q]]=ROM[EN+IDX[q]]
    return bytes(rom_checksum.fix(r))
def run(k):
    f={0x6354:90.,0x6898:745.,0x689C:745.,**(B.HEALTHY_NET if k=='net' else {})}; c=W.Car(N,STEP[0][1],gear=3,force=f,rom=only(k[5:]) if k[:5]=='only ' else None); o={}
    if k=='net': [c.e.put(x,1,0) for x in B.HEALTHY_NET]
    if k=='silent': c.e.c.stub[0x9ED90>>1]=5
    for n,s,ms in STEP: c.state(s); c.drive(ms); o[n]={**{q:c.f(a) for q,a in OUT.items()},**{q:c.b(a) for q,a in FLAG.items()},'[971C]':c.b(0x971C),'[9704]':c.b(0x9704)}
    return k,o,[q for t,q in c.said(0)],dict(c.e.bad)
if __name__=='__main__':
    KEY=('as is','net','silent'); Q=('P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138')
    OFF=[q for q in Q if q not in IDX]; Q=tuple(q for q in Q if q in IDX); print('switched off in the file, so without effect:',*OFF)
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(run,KEY+tuple('only '+q for q in ('none',)+Q),1)}
    ok=[]; same=lambda a,b:abs(a-b)<=max(.004*abs(b),.02 if abs(b)>1 else .004); D={k:{(n,q) for n in R[k][0] for q in R[k][0][n] if q[0]!='[' and not same(R[k][0][n][q],R['silent'][0][n][q])} for k in R if k!='silent'}
    for k in KEY: print('%-7s codes %s | over the six states: [971C] %s, [9704] %s'%(k,' '.join(R[k][1]),*[' '.join(str(R[k][0][n][q]) for n in R[k][0]) for q in('[971C]','[9704]')]))
    for k in KEY[:2]:
        print('%s against silent: %d of %d readings differ'%(k,len(D[k]),len(STEP)*(len(OUT)+len(FLAG))))
        for n,*_ in STEP:
            z=[q for q in list(OUT)+list(FLAG) if (n,q) in D[k]]
            if z: print('   %-9s |'%n,'; '.join('%s %.4g, silent %.4g'%(q,R[k][0][n][q],R['silent'][0][n][q]) for q in z))
    print('one code allowed: what differs from silent'); W1={}
    for q in ('none',)+Q: d=D['only '+q]; W1[q]=sorted({x for _,x in d}); print('   %-5s |'%q,', '.join(W1[q]) or 'nothing','| at',', '.join(n for n,*_ in STEP if any(a==n for a,_ in d)) or '-')
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('M0',not any(r[2] for r in R.values()),'every function ran')
    say('M1',not D['only none'],'two ways of having no codes give the same readings')
    say('M2',not {q for _,q in D['as is']|D['net']}&{'timing','knock advance','IAM','cam target','mixture command','load'},'timing, knock advance, IAM, cams, mixture command and load do not change with the codes')
    say('M3',not [n for n,q in D['net'] if q in('boost target','duty %','plate target %','torque request')],'with [971C] and [9704] at 0 boost, duty, throttle and torque are those of a car without codes')
    say('M4',all(q in('pulse us','AFC','AFL','closed loop','learning stopped') for _,q in D['net']),'what is left is closed loop and fuel learning, which the fuel models switch on by hand ([6552] = 1, [9709] = 0)')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
