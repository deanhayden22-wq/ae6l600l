#!/usr/bin/env python3
"""Row 430: the timing half of the December plan (eight cells of the four base timing maps, 3000 to 3700 rpm) put on top of the real 20.19g, in memory.  Steady points, warm.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,files_19g,rom_checksum,check_tune
W=F.W; M=F.M; files_19g.put(M.ROMS); G=M.ROMS['20.19g']; r_=bytearray(G); was=[]
for a in F.BASE:
    for (y,x),v in F.T.items(): n=a+F.cell(F.BY[a],G,y,x); was.append(G[n]*.3515625-20-(F.E[n]*.3515625-20)); r_[n]=round((v+20)/.3515625)
NEW=bytes(rom_checksum.fix(r_)); M.ROMS['g with timing']=NEW; N=('20.19g','g with timing'); OUT={'timing':0x7E90,'cam':0x9244,'mixture':0x7310,'load':0x63F8,'pulse':0x7D94,'torque':0x8558,'boost target':0x5CA4}
R_=(2600,2800,3000,3100,3200,3300,3450,3600,3800,4000,4200,4600); L_=(.7,.8,.9,1.,1.1,1.2,1.35,1.5,1.7,1.9)
SEE=lambda n:n
OUTS=lambda c:{q:c.f(a) for q,a in OUT.items()}
def row(k):
    """one warm-up per engine speed, then 2 s at each load (against 7 s from the start at every point: the same, see the trace)"""
    n,r=k; st=lambda l:dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=F.volts(SEE(n),l*r/60)); c=W.Car(n,st(L_[0]),force={0x6354:0.,0x6350:88.,0x6364:20.,0x971C:0,0x9704:0}); c.drive(3000); o=[]
    for l in L_: c.state(st(l)); c.drive(2000); o.append(((n,(r,l)),OUTS(c),dict(c.e.bad)))
    return o
if __name__=='__main__':
    SP=[(r,l) for r in R_ for l in L_]
    with Pool(9) as p: R={z[0]:z[1:] for q in p.map(row,[(n,r) for n in N for r in R_],1) for z in q}
    d=lambda s,q:R[N[1],s][0][q]-R[N[0],s][0][q]; print('the eight cells hold the same in g as in 20.19e:',max(map(abs,was))<.01); print('timing, with the plan less 20.19g | load',*L_); [print('   %d |'%r,' '.join('%+5.2f'%d((r,l),'timing') for l in L_)) for r in R_]
    w={q:max(abs(d(s,q)) for s in SP) for q in OUT}; print('largest difference:',{a:round(b,3) for a,b in w.items()}); new=sorted({k for _,k,_ in check_tune.check(NEW,F.E)}-{k for _,k,_ in check_tune.check(G,F.E)}); print('check_tune lines beyond those of 20.19g:',new or 'none'); Z=[s for s in SP if 3100<=s[0]<=3600 and .9<=s[1]<=1.2]; z=[d(s,'timing') for s in Z]; ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('T0',not any(v[-1] for v in R.values()),'every function ran'); say('T1',-.75<min(z) and max(z)<-.4,'highway zone, 3100 to 3600 rpm, load 0.9 to 1.2: %.2f to %.2f degrees'%(min(z),max(z))); say('T2',all(w[q]<.05 for q in OUT if q not in('timing','pulse')) and w['pulse']<1,'nothing else moves'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
