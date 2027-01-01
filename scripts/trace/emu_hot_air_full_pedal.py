#!/usr/bin/env python3
"""Row 364: the same pull of 20.19e (3rd gear, full pedal from 2500 rpm, turbo model of emu_boost_loop_whole_program.py) with intake air at 50, 80, 110 and 140 F; thinner air for the airflow signal by absolute temperature.  Stock timing beside it.
Then the 20.19c/e logs: steps down of FBKC and FLKC per minute over load 1.2 and over 2.0, by intake air temperature.  Needs the raw logs."""
import csv,glob,math,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_boost_loop_whole_program as B
W,PSI,at=B.W,B.PSI,B.at; ATM=14.4; AIR=(50,80,110,140); BAND=((0,60),(60,80),(80,95),(95,110),(110,200)); K=lambda f:(f-32)/1.8+273
LOGS='/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv'
def pull(k):
    n,air=k; s=dict(p=0.,rpm=2500.); d=[75.]; L=[]
    st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=B.volts(n,min(430.,.095*(s['p']+ATM)*s['rpm']/60*K(80)/K(air))),speed=20*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6364:(air-32)/1.8,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(15000)
    def f(_,t):
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6400.,s['rpm']+5.5); goal=at(B.HOLD,s['rpm'])+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4)); L.append((s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x7E90),c.f(0x63F8),14.7/c.f(0x7310),max(c.f(0x7D94+4*i) for i in range(4))*s['rpm']/1.2e6))
    c.drive(7200,f); return k,[next(x for x in L if x[0]>=r) for r in range(3200,6401,400)],dict(c.e.bad)
def log(f):
    o={}; p=None
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,maf,fb,fl,iat,ect=[float(r[k]) for k in('time','RPM','MAF','FBKC','FLKC','IAT','ECT')]
        except Exception: continue
        if p and 0<t-p[0]<.5 and rpm>1500:
            l=60*maf/rpm
            for a,b in BAND:
                if a<=iat<b:
                    for lo in(.9,1.2,2.0):
                        if l>=lo and (lo>.9 or l<1.2): q=o.setdefault((lo,a),[0,0,0.]); q[0]+=t-p[0]; q[1]+=fb<p[1]-.1 or fl<p[2]-.1; q[2]+=iat*(t-p[0])
        p=(t,fb,fl)
    return o
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    with Pool(11) as p: Z=p.map(job,[(pull,(n,a)) for n in('20.19e','stock') for a in AIR]+[(log,f) for f in glob.glob(LOGS,recursive=True)],1)
    R={z[0]:z[1:] for n,z in Z if n=='pull'}; O={}
    for n,z in Z:
        if n=='log':
            for k,v in z.items(): q=O.setdefault(k,[0,0,0.]); q[:]=[x+y for x,y in zip(q,v)]
    for what,i in(('boost psi',1),('target psi',2),('duty %',3),('timing',4),('load',5),('mixture asked',6),('injectors open %, widest, without dead time',7)):
        print(what,'| rpm',*range(3200,6401,400)); [print('   20.19e %3d F |'%a,' '.join('%5.1f'%x[i] if i!=5 else '%5.2f'%x[i] for x in R['20.19e',a][0])) for a in AIR]
        if i==4: [print('   stock  %3d F |'%a,' '.join('%5.1f'%x[i] for x in R['stock',a][0])) for a in AIR]
    print('logs: load | intake air F: minutes, knock steps, per minute (95 % range)'); rate={}
    def rng(n,m): return (max(0,n-1.96*math.sqrt(n)) if n>8 else 0. if not n else n*.35)/m,(n+1.96*math.sqrt(n) if n>8 else n+3.)/m
    for lo in(.9,1.2,2.):
        q=[]
        for a,b in BAND:
            if (lo,a) in O and O[lo,a][0]>20: s,n,_=O[lo,a]; rate[lo,a]=(n/s*60,*rng(n,s/60),s/60,n); q.append('%d-%d: %.1f min, %d, %.2f (%.2f to %.2f)'%(a,b,s/60,n,*rate[lo,a][:3]))
        print('   %s |'%{.9:'0.9 to 1.2',1.2:'1.2 and more',2.:'2.0 and more'}[lo],' | '.join(q))
    ok=[]; e=lambda a,i:[x[i] for x in R['20.19e',a][0]]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('H0',not any(r[1] for r in R.values()),'every function ran')
    g=[x-y for x,y in zip(e(80,4),e(140,4))]; say('H1',all(-.5<x<3.2 for x in g),'timing at 140 F against 80 F: %s degrees less over the pull'%' '.join('%.1f'%x for x in g))
    say('H2',all(abs(x-y)<.1 for x,y in zip(e(80,2),e(140,2))) and max(abs(x-y) for x,y in zip(e(80,1),e(140,1)))<.3,'target and boost the same')
    say('H3',all(x>y for x,y in zip(e(80,7),e(140,7))),'injectors %.0f %% open at most at 80 F, %.0f at 140 F'%(max(e(80,7)),max(e(140,7))))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
