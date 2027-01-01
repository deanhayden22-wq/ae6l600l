#!/usr/bin/env python3
"""Row 380: "Timing Compensation A (IAT)" made to go down again under 50 F (-0.5 at 50, -1.1 at 32, -1.8 at 14 F and colder) in a copy of 20.19e in memory, with its activation table as it is (all from load 0.6).
Steady points in the cells where December knocked, a cold start, and the full pull in cold air.  Then: what would it have done in the December logs (how much of the time over load 0.8 was under 50 F)?  Needs the raw logs."""
import csv,glob,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_hot_pull_backs_off as Q
from emu_knock_whole_program import volts
W,M,P=Q.W,Q.M,Q.P; import rom_checksum
def cold():
    r=bytearray(Q.BASE); v=[y-(0. if x>55 else .5 if x>40 else 1.1 if x>25 else 1.8) for x,y in zip(Q.AX,Q.OLD)]; Q.store(r,Q.A,v); return bytes(rom_checksum.fix(r)),v
NEW,V=cold(); M.ROMS['cold']=NEW; SP=((2800,.3),(2800,.9),(3000,1.2),(3400,1.5),(4000,2.2)); AIR=(14,32,41,50,60,80)
def steady(k):
    n,a,(rpm,l)=k; c=W.Car(n,dict(rpm=float(rpm),speed=rpm/35.,pedal=2.4,map=500+l*300,maf=volts(n,l*rpm/60)),force={0x6354:0.,0x6364:(a-32)/1.8}); c.drive(5000); return k,c.f(0x7E90),c.f(0x8AFC),dict(c.e.bad)
def idle(k):
    n,a=k; c=W.Car(n,dict(rpm=900.,speed=0.,pedal=.95,map=260.,maf=volts(n,3.5)),force={0x6354:(a-32)/1.8,0x6350:30.,0x6364:(a-32)/1.8}); o=[]
    for _ in range(4): c.drive(5000); o.append(c.f(0x7E90))
    return k,o,dict(c.e.bad)
def log(f):
    o={}; p=None; v=re.search(r'20\.19[a-e]?',f).group(); last=-9
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,maf,iat,fb,fl=[float(r[k]) for k in('time','RPM','MAF','IAT','FBKC','FLKC')]
        except Exception: continue
        if p and 0<t-p[0]<.5 and rpm>1500 and 60*maf/rpm>=.8:
            q=o.setdefault((v,'under 41' if iat<41 else '41-50' if iat<50 else '50-60' if iat<60 else 'over 60'),[0.,0]); q[0]+=(t-p[0])/60
            if (fb<p[1]-.1 or fl<p[2]-.1) and t-last>1: q[1]+=1; last=t
        p=(t,fb,fl)
    return o
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    F=glob.glob('/home/dean/personal/ae6l600l/logs/*20.19*/**/log0*.csv',recursive=True)
    with Pool(11) as p: Z=p.map(job,[(P.pull,(n,a)) for n in('20.19e','cold') for a in(32,80)]+[(steady,(n,a,s)) for n in('20.19e','cold') for a in AIR for s in SP]+[(idle,(n,a)) for n in('20.19e','cold') for a in(32,80)]+[(log,f) for f in F],1)
    G=lambda f:{z[0]:z[1:] for n,z in Z if n==f}; S,R,I=G('steady'),G('pull'),G('idle'); L={}
    for n,z in Z:
        if n=='log':
            for k,v in z.items(): q=L.setdefault(k,[0.,0]); q[0]+=v[0]; q[1]+=v[1]
    print('air F',*[round(x) for x in Q.AX[:9]]); print('now  ',*['%.1f'%x for x in Q.OLD[:9]]); print('copy ',*['%.1f'%x for x in Q.flat(Q.A.read(NEW))[:9]])
    print('steady timing | rpm load | air',*AIR,'F: as it is | copy')
    for s in SP: print('   %d %.1f |'%s,' | '.join(' '.join('%5.1f'%S[n,a,s][0] for a in AIR) for n in('20.19e','cold')))
    print('full pull, timing at',*range(3200,6401,400),'rpm'); [print('   %-7s %d F |'%(n,a),' '.join('%5.1f'%x[4] for x in R[n,a][0])) for a in(32,80) for n in('20.19e','cold')]
    print('idle after a start with cool engine, timing at 5, 10, 15, 20 s'); [print('   %-7s %d F |'%(n,a),' '.join('%.1f'%x for x in I[n,a][0])) for a in(32,80) for n in('20.19e','cold')]
    print('logs, load over 0.8, 1500 rpm up | minutes, knock steps, a minute'); [print('   %-7s %-9s | %5.1f %3d %.2f'%(*k,*v,v[1]/v[0])) for k,v in sorted(L.items()) if v[0]>.5]
    ok=[]; g=lambda n,a,s:S[n,a,s][0]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('K0',not any(z[-1] for d in(S,R,I) for z in d.values()),'every function ran')
    d=[g('20.19e',32,s)-g('cold',32,s) for s in SP[1:]]; say('K1',all(.9<x<1.3 for x in d),'32 F: %.1f to %.1f degrees less from load 0.9 up'%(min(d),max(d)))
    say('K2',all(abs(g('20.19e',80,s)-g('cold',80,s))<.05 for s in SP) and max(abs(x[4]-y[4]) for x,y in zip(R['20.19e',80][0],R['cold',80][0]))<.05,'80 F: nothing changes')
    say('K3',abs(g('20.19e',14,SP[0])-g('cold',14,SP[0]))<.05 and all(abs(x-y)<.1 for a in(32,80) for x,y in zip(I['20.19e',a][0],I['cold',a][0])),'load 0.3 and idle do not change')
    e=[g('cold',a,(3000,1.2)) for a in(32,41,50,80)]; say('K4',max(e[:3])-e[3]<1.6,'3000 rpm, load 1.2: %s degrees at 32, 41, 50, 80 F'%' '.join('%.1f'%x for x in e))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
