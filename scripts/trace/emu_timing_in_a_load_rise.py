#!/usr/bin/env python3
"""Row 379: load goes up quickly in the whole program of 20.19e (and stock): which of the terms of the final timing sum (0x03F618..0x03F674) differ from their steady values at the same rpm and load?
Every term's address is read from the ROM.  Ramps of 0.3, 0.5 and 1 s, rpm steady or rising, with the pedal open before or closed before.  dev = final timing in the ramp minus steady timing at that load."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
ROM=W.M.ROMS['20.19e']; TERM=[]
for a in range(0x3F618,0x3F676,2):
    w=int.from_bytes(ROM[a:a+2],'big')
    if w>>12==0xD: p=(a&~3)+4+4*(w&255); TERM.append(int.from_bytes(ROM[p+2:p+4],'big'))
NAME={0x7F0C:'base map part',0x8000:'cold-engine retard',0x81EC:'knock terms',0x8028:'retard at the end of a fuel cut',0x8038:'scan-tool setting',0x803C:'request from the network',0x805C:'pull when the pedal leaves closed (224)',0x7FBC:'cold-start retard'}
F={0x6354:0.,0x6350:88.,0x6364:25.,0x971C:0,0x9704:0}
def st(n,rpm,l,ped): return dict(rpm=float(rpm),pedal=ped,map=300+l*330,maf=volts(n,l*rpm/60),speed=rpm*.0285)
def steady(k):
    n,rpm,l=k; c=W.Car(n,st(n,rpm,l,2.6),gear=3,force=F); c.drive(6000); return k,c.f(0x7E90),[c.f(a) for a in TERM],dict(c.e.bad)
def ramp(k):
    n,rpm,sec,closed,acc=k; c=W.Car(n,st(n,rpm,.3 if closed else .5,.95 if closed else 1.9),gear=3,force=F); c.drive(8000); o=[]; r=rpm
    for i in range(140):
        u=min(1.,i/100/sec); r+=acc/100; c.state(st(n,r,(.3 if closed else .5)+(2.1 if closed else 1.9)*u,2.8 if i>2 else (.95 if closed else 1.9))); c.drive(10); o.append((c.f(0x63F8),c.f(0x7E90),[c.f(a) for a in TERM],r))
    return k,o,dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    LD=[.3+.1*i for i in range(22)]; K=[(n,r,s,c,a) for n in('20.19e','stock') for r in(2200,3200) for s in(.3,1.) for c in(0,1) for a in(0,)]+[('20.19e',2400,.5,c,1200) for c in(0,1)]
    with Pool(11) as p: Z=p.map(job,[(steady,(n,r,l)) for n in('20.19e','stock') for r in(2200,3200) for l in LD]+[(ramp,k) for k in K],1)
    Q={z[0]:z[1:] for n,z in Z if n=='steady'}; R={z[0]:z[1:] for n,z in Z if n=='ramp'}; print('terms of the sum:',' '.join('%04X'%a for a in TERM)); ok=[]; D={}
    def at(n,r,l,i=None):
        x=max(0.,min(20.999,(l-.3)*10)); j=int(x); u=x-j; g=lambda q:Q[n,r,LD[q]][0] if i is None else Q[n,r,LD[q]][1][i]; return g(j)*(1-u)+g(j+1)*u
    print('rom, rpm, seconds, pedal closed before, rpm/s | timing minus steady timing at the same load: lowest, highest in the rise | terms that differ by over 0.5 from steady (largest)')
    for k in K:
        n,r,s,cl,a=k; o=R[k][0]
        if a: print('   %s %d %.1f %d %d | rpm rising: lowest timing %.1f at load %.2f | '%(*k,*min((x[1],x[0]) for x in o)),', '.join('%04X %.1f'%(t,max((x[2][i] for x in o),key=abs)) for i,t in enumerate(TERM) if t in(0x805C,0x8028,0x803C,0x8038) and max(abs(x[2][i]) for x in o)>.5)); D[k]=o; continue
        d=[x[1]-at(n,r,x[0]) for x in o[1:]]; w=[]
        for i,t in enumerate(TERM):
            m=max((x[2][i]-at(n,r,x[0],i) for x in o[1:]),key=abs)
            if abs(m)>.5: w.append('%04X %+.1f'%(t,m))
        D[k]=(min(d),max(d),w); print('   %s %d %.1f %d %d | %+.1f %+.1f | %s'%(*k,min(d),max(d),', '.join(w) or 'none'))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('D0',not any(x[1] for x in R.values()) and not any(x[2] for x in Q.values()),'every function ran')
    op=[D[k] for k in K if not k[3] and not k[4] and k[0]=='20.19e']; say('D1',all(x[0]>-1.5 for x in op),'pedal already open: nothing takes timing off in the rise (lowest %+.1f)'%min(x[0] for x in op))
    say('D2',max(abs(x[2][TERM.index(0x805C)]) for x in D['20.19e',2400,.5,1,1200])>5>max(abs(x[2][TERM.index(0x805C)]) for x in D['20.19e',2400,.5,0,1200]),'only from a closed pedal with rpm rising: [805C] pulls %.1f degrees'%max(abs(x[2][TERM.index(0x805C)]) for x in D['20.19e',2400,.5,1,1200]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
