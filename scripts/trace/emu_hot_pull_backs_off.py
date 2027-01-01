#!/usr/bin/env python3
"""Row 372: two ways to make a full pull in hot air gentler, in copies of 20.19e in memory.
  timing: "Timing Compensation A (IAT)" made EXTRA degrees steeper from 104 F up, and its activation table turned down below load 1.4 so that light load keeps what it has;
  boost:  the boost target by intake air temperature lowered from 104 F up.
The pull of emu_hot_air_full_pedal.py at 80, 110 and 140 F, and steady points at light load.  Not a proposal: how much is needed only logs can say."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,rom_checksum,emu_hot_air_full_pedal as P
from emu_knock_whole_program import volts
W=P.W; M=W.M; D=defs.load(); BASE=M.ROMS['20.19e']; FMT={'uint8':'>B','int8':'>b','uint16':'>H','int16':'>h','float':'>f'}
A=D.get('Timing Compensation A (IAT)'); ACT=D.get('Timing Compensation A (IAT) Activation'); flat=lambda v:[y for x in v for y in flat(x)] if isinstance(v,(list,tuple)) else [v]
def store(r,t,vals):
    f=FMT[t.scaling.storagetype]; w=struct.calcsize(f); ex=compile(t.scaling.toexpr,'x','eval'); g=lambda x:eval(ex,{'__builtins__':{}},{'x':float(x)}); k=g(1)-g(0)
    for i,v in enumerate(vals): q=(v-g(0))/k; struct.pack_into(f,r,t.address+i*w,q if f=='>f' else max(0,min(255 if f=='>B' else 65535,round(q))))
def xs(t): return [list(a.read(BASE)) for a in t.axes if a.address]
AX=xs(A)[0]; OLD=flat(A.read(BASE)); EXTRA={104:1.,122:2.,140:3.5}
def timing():
    r=bytearray(BASE); new=[v-next((e for q,e in sorted(EXTRA.items(),reverse=True) if x>=q-1),0.) for x,v in zip(AX,OLD)]; store(r,A,new)
    X,Y=xs(ACT); LD=X if max(X)<5 else Y; a=flat(ACT.read(BASE)); nx=len(X); i122=min(range(len(AX)),key=lambda i:abs(AX[i]-122)); keep=100*OLD[i122]/new[i122]-100
    for j in range(len(a)): l=LD[j%nx] if LD is X else LD[j//nx]; a[j]=max(a[j],-100) if a[j]<-90 else (keep if l<1.3 else 0.)
    store(r,ACT,a); return bytes(rom_checksum.fix(r)),new,keep
NEW=timing(); M.ROMS['timing']=NEW[0]
B=next((t for t in D.tables if t.address and 'arget Boost' in t.name and 'IAT' in t.name),None)
def boost():
    r=bytearray(BASE); X=xs(B)[0]; v=flat(B.read(BASE)); n=len(X); v=[w-(0 if X[i%n]<103 else 5. if X[i%n]<121 else 10. if X[i%n]<139 else 15.) for i,w in enumerate(v)]; store(r,B,v); return bytes(rom_checksum.fix(r))
if B: M.ROMS['boost']=boost()
SP=((2000,.3),(2400,.8),(2400,1.1),(3000,1.25),(3000,1.5))
def steady(k):
    n,a,(rpm,l)=k; c=W.Car(n,dict(rpm=float(rpm),speed=rpm/35.,pedal=2.4,map=500+l*300,maf=volts(n,l*rpm/60)),force={0x6354:0.,0x6364:(a-32)/1.8}); c.drive(5000); return k,c.f(0x7E90),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    R_=['20.19e','timing']+(['boost'] if B else [])
    with Pool(11) as p: Z=p.map(job,[(P.pull,(n,a)) for n in R_ for a in(50,80,110,140)]+[(steady,(n,a,s)) for n in('20.19e','timing') for a in(80,110,140) for s in SP],1)
    R={z[0]:z[1:] for n,z in Z if n=='pull'}; S={z[0]:z[1:] for n,z in Z if n=='steady'}
    print('air F',*[round(x) for x in AX]); print('now  ',*['%.1f'%x for x in OLD]); print('copy ',*['%.1f'%x for x in flat(A.read(NEW[0]))],'| activation below load 1.3: %.0f'%NEW[2])
    if B: print(B.name,'| air F',*[round(x) for x in xs(B)[0]],'| now',*['%.1f'%x for x in flat(B.read(BASE))],'| copy',*['%.1f'%x for x in flat(B.read(M.ROMS['boost']))])
    for what,i in(('timing',4),('boost psi',1),('target psi',2)):
        print(what,'in the pull | rpm',*range(3200,6401,400))
        for n in R_: [print('   %-7s %3d F |'%(n,a),' '.join('%5.1f'%x[i] for x in R[n,a][0])) for a in(50,80,110,140)]
    print('steady timing: rpm load | 80, 110, 140 F as it is | copy'); 
    for s in SP: print('   %d %.2f |'%s,' | '.join(' '.join('%5.1f'%S[n,a,s][0] for a in(80,110,140)) for n in('20.19e','timing')))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    g=lambda n,a,i:[x[i] for x in R[n,a][0]]
    say('G0',not any(r[1] for r in list(R.values())+list(S.values())),'every function ran')
    say('G1',max(abs(x-y) for x,y in zip(g('20.19e',80,4),g('timing',80,4)))<.1 and max(abs(x-y) for x,y in zip(g('20.19e',50,4),g('timing',50,4)))<.1,'up to 80 F nothing changes')
    d=[x-y for x,y in zip(g('20.19e',140,4),g('timing',140,4))]; say('G2',all(2.5<x<4.2 for x in d[2:8]),'at 140 F the pull gets %s degrees less'%' '.join('%.1f'%x for x in d))
    e=max(abs(S['20.19e',a,s][0]-S['timing',a,s][0]) for a in(80,110,140) for s in SP if s[1]<1.2); say('G3',e<.9,'light load: %.1f degrees apart at most'%e)
    if B: q=[x-y for x,y in zip(g('20.19e',140,1),g('boost',140,1))]; say('G4',max(q)>1,'boost copy: %s psi less at 140 F'%' '.join('%.1f'%x for x in q))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
