#!/usr/bin/env python3
"""Row 392: the six small edits of item 540, the hot pull that backs off (559) and the cam step put back (568), all in one copy of 20.19e in memory.  Each alone against all together,
in a full 3rd gear pull with the turbo model at 30, 80 and 140 F air, and at steady points.  The sensor gives the same voltage in every copy, so the airflow curve acts too.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_small_edits_together as Y,emu_hot_pull_backs_off as HP,emu_cam_put_back as CB,emu_hot_air_full_pedal as P,rom_checksum,check_tune
W,B,PSI,ATM,at=P.W,P.B,P.PSI,P.ATM,P.at; M=W.M; E=Y.BASE
ONE={**Y.ONE,'hot':HP.NEW[0],'cam':CB.make(1)[0]}; DIFF={n:{i for i in range(len(E)) if r[i]!=E[i] and not 0xFFB00<=i<0xFFC00} for n,r in ONE.items()}
def put(names):
    r=bytearray(E)
    for n in names:
        for i in DIFF[n]: r[i]=ONE[n][i]
    return bytes(rom_checksum.fix(r))
R_={'as is':E,'six':put(Y.ONE),'hot':put(['hot']),'cam':put(['cam']),'all':put(ONE)}
for m in(M,B.W.M,W.M): m.ROMS.update(R_)
AIR=(30,80,140)
def pull(k):
    n,air=k; s=dict(p=0.,rpm=2500.); d=[75.]; L=[]; cut=[0,0]
    st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=B.volts('20.19e',min(430.,.095*(s['p']+ATM)*s['rpm']/60*P.K(80)/P.K(air))),speed=20*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6364:(air-32)/1.8,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(40000); t0=c.t
    def f(_,t):
        off=c.u16(0x7D80)==0xFFFF; cut[1]+=off and not cut[0]; cut[0]=off
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6400.,s['rpm']+5.5); goal=at(B.HOLD,s['rpm'])+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4)); L.append((s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x7E90),14.7/c.f(0x7310),c.f(0x9244),max(c.f(0x7D94+4*i) for i in range(4))*s['rpm']/1.2e6))
    c.drive(7200,f); return k,[next(x for x in L if x[0]>=r) for r in range(2800,6401,400)],cut[1],sorted({q for _,q in c.said(t0)}),max(x[1] for x in L),dict(c.e.bad)
SP=((1700,1.1),(2200,.8),(2200,1.1),(2800,1.2),(3300,.95),(3300,1.3))
def steady(k):
    n,a,(r,l)=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=B.volts('20.19e',l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:(a-32)/1.8,0x971C:0,0x9704:0}); c.drive(8000); return k,c.f(0x7E90),c.f(0x9244),c.f(0x7310),c.f(0x7D94),c.f(0x63F8),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    hit=[(a,b,len(DIFF[a]&DIFF[b])) for a in DIFF for b in DIFF if a<b and DIFF[a]&DIFF[b]]; print('bytes changed:',{n:len(v) for n,v in DIFF.items()},'| bytes two edits both change:',hit or 'none')
    with Pool(11) as p: Z=p.map(job,[(pull,(n,a)) for n in R_ for a in AIR]+[(steady,(n,a,s)) for n in R_ for a in(80,140) for s in SP],1)
    U={z[0]:z[1:] for n,z in Z if n=='pull'}; S={z[0]:z[1:] for n,z in Z if n=='steady'}
    for what,i in(('boost psi',1),('target psi',2),('timing',3),('mixture asked',4),('injectors open %',6)):
        print(what,'| rpm',*range(2800,6401,400)); [print('   %-6s %3d F |'%(n,a),' '.join('%5.1f'%(x[i]*(1 if i!=6 else 1)) for x in U[n,a][0])) for a in AIR for n in R_]
    print('cuts, codes, highest boost:',' '.join('%s %d F: %d %s %.1f;'%(*k,v[1],v[2],v[3]) for k,v in U.items()))
    print('steady: air, rpm, load | timing as is, six, hot, cam, all | cam target as is, all | ECU load as is, all')
    for a in(80,140):
        for s in SP: print('   %3d %d %.2f |'%(a,*s),' '.join('%.1f'%S[n,a,s][0] for n in R_),'| %.1f %.1f | %.2f %.2f'%(S['as is',a,s][1],S['all',a,s][1],S['as is',a,s][4],S['all',a,s][4]))
    print('check_tune on the copy with all:',sorted({k for _,k,_ in check_tune.check(R_['all'],E)})); ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    g=lambda n,a,i:[x[i] for x in U[n,a][0]]
    say('L0',not any(v[-1] for v in list(U.values())+list(S.values())),'every function ran'); say('L1',not hit,'no byte is changed by two edits')
    say('L2',not any(v[1] or v[2] for v in U.values()),'no cut and no code in any pull')
    d=[x-y for x,y in zip(g('six',140,3),g('all',140,3))]; e=[x-y for x,y in zip(g('as is',140,3),g('hot',140,3))]; say('L3',max(abs(x-y) for x,y in zip(d,e))<.6,'at 140 F the hot edit takes the same timing with the others there: %s against %s alone'%(' '.join('%.1f'%x for x in d),' '.join('%.1f'%x for x in e)))
    q=max(abs(x-y) for a in(30,80) for x,y in zip(g('six',a,3),g('all',a,3))); say('L4',q<.3,'at 30 and 80 F cam and hot edit leave the timing of the pull alone: %.2f'%q)
    w={(a,s):S['all',a,s][0]-sum(S[n,a,s][0] for n in('six','hot','cam'))+2*S['as is',a,s][0] for a in(80,140) for s in SP}; z=(3300,1.3)
    say('L5',all(abs(v)<.35 for (a,s),v in w.items() if s!=z),'steady, five points of six: timing is the sum of the single edits within %.2f'%max(abs(v) for (a,s),v in w.items() if s!=z))
    say('L6',w[140,z]>.8 and S['all',140,z][4]<1.3*.995,'at 3300 rpm, load 1.3 it is not: the airflow curve takes the ECU load from %.2f to %.2f, over the border of the hot edit, which then takes %.1f degrees less off at 140 F'%(S['as is',140,z][4],S['all',140,z][4],w[140,z]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
