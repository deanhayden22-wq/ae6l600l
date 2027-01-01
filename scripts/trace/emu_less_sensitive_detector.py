#!/usr/bin/env python3
"""Row 424: what would a less sensitive knock detector hide?  The ROM's own detector 0x043782 is fed a made-up signal, one call per firing, and two edits are tried: a larger factor (0x0AE6D4 and the three other cylinders, 3.55 at 3300 rpm now) and a higher floor of the spread (0x0AE290, 10 now).
The signal: each cylinder's normal level times noise.  The size of that noise on the car is NOT known, so it is chosen such that the detector trips by itself as often as the logged flag at light load, 0.06 to 0.38 per 1000 firings (item 596), for two shapes of noise: bell-shaped in counts, and with longer tails.
Then a single knock of x times the normal signal is added to every 89th firing and the detector asked whether it sees it.  A study, not a proposal; nothing in rom/ is changed."""
import math,os,random,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import fast_emu as Q
ROM=open(os.path.join(H,'..','..','rom','AE5L600L 20g rev 20.19f.bin'),'rb').read(); u32=lambda r,a:struct.unpack_from('>I',r,a)[0]
DATA=[u32(ROM,a+12) for a in(0xAE6D4,0xAE6E8,0xAE6FC,0xAE710)]; FL=(u32(ROM,0xAE290+8),); K0=3.55; G=2; MED=32*math.log2(.3/2**-7.68)-32*G          # normal level 0.3 V, gain code held at 2
def rom(k,floor):
    r=bytearray(ROM)
    for d in DATA:
        for i in range(36): struct.pack_into('>f',r,d+4*i,struct.unpack_from('>f',r,d+4*i)[0]*k)
    if floor: n=struct.unpack_from('>H',r,0xAE290)[0]; [struct.pack_into('>f',r,FL[0]+4*i,max(float(floor),struct.unpack_from('>f',r,FL[0]+4*i)[0])) for i in range(n)]          # float32 table
    return bytes(r)
def noise(shape,sd,R):
    if shape=='bell': return lambda:R.gauss(0,sd)
    return lambda:(R.expovariate(1)*(1 if R.random()<.5 else -1))*sd/math.sqrt(2)
def run(k):
    """one stretch of firings; for every firing the factor at which the detector would just trip is worked out from its own numbers, so each factor is read off one run (D2 checks that against a changed file)"""
    (shape,sd),fac,floor,x,n,seed=k; e=Q.Fast(rom(fac,floor)); R=random.Random(seed); nz=noise(shape,sd,R); f=Q.T.f2b
    for a,v in((0x6624,3300.),(0x63F8,1.1),(0x80FC,.0625),(0x8100,.05),(0x8104,.02),(0x813C,MED)): e.put(a,4,f(v))
    e.put(0x67EC,2,4000)
    for c in range(4):
        e.put(0x816C+4*c,4,f(12.)); e.put(0x817C+4*c,4,f(MED)); e.put(0x819C+4*c,4,0); e.put(0x81D0+c,1,G); [e.put(a+c,1,0) for a in(0x81B6,0x81B2,0x81D4)]
    no=nk=0; A=[0]*len(FAC); B=[0]*len(FAC); flags=0; agree=[]; sp=0.
    for i in range(n+4000):
        s=2**(nz()/32); hit=x and i%89==0
        if hit: s+=x
        e.put(0x81AC,1,i&3); e.put(0x4304,4,f(min(5.,.3*s))); e.put(0x81BA,1,0); e.call(0x043782)
        if i<4000: continue
        b=e.b(0x81BA); S,t,w=e.f(0x8138),e.f(0x8154),e.f(0x8150); agree+=[(i,S,t,b)] if bool(b)!=(S>=t) else []; sp+=w; q=(fac*K0+(S-t)/w)/K0
        if hit: nk+=1; B=[v+(q>=g) for v,g in zip(B,FAC)]
        else: no+=1; flags+=b; A=[v+(q>=g) for v,g in zip(A,FAC)]
    return k,no,A,nk,B,flags,agree,sp/n,dict(e.bad)
BIG=('tails',12.); NZ=(('bell',12.),('tails',6.),('tails',7.)); FAC=(1.,1.2,1.4,1.7); FLOOR=(0,13,16); SIZE=(1.,1.5,2.,3.,4.,6.,8.)
if __name__=='__main__':
    J=[(z,1.,l,0,600000,1) for z in NZ for l in FLOOR]+[(BIG,1.4,0,0,100000,1),(BIG,1.,0,0,100000,1)]+[(z,1.,l,x,60000,2) for z in NZ for l in FLOOR for x in SIZE]
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(run,J,1)}
    print('normal level %.0f counts; threshold now = baseline + %.2f x spread (10 to 16)'%(MED,K0)); T={}
    print('noise | edit | trips by itself per 1000 firings | share of single knocks seen, knock = x times the normal signal:',*SIZE)
    for z in NZ:
        for l in FLOOR:
            for i,g in enumerate(FAC):
                if l and i: continue
                a=R[z,1.,l,0,600000,1]; q=[100*R[z,1.,l,x,60000,2][3][i]/R[z,1.,l,x,60000,2][2] for x in SIZE]; T[z,l,g]=1000*a[1][i]/a[0],q; print('   %-5s %2d | %-22s | %.3f | %s'%(*z,'now' if g==1 and not l else 'factor x %.1f (%.2f)'%(g,g*K0) if g>1 else 'floor %d'%l,T[z,l,g][0],' '.join('%3.0f'%v for v in q)))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('D0',not any(v[-1] for v in R.values()),'every function ran'); bad=[(k,x) for k,v in R.items() for x in v[5]]; print('flag not as signal > threshold:',len(bad),bad[:6]); say('D1',not bad,'the flag comes up exactly when the signal reaches [8154] (equal counts too: first tried as over, one firing in 9 million differed)')
    a,b=R[BIG,1.4,0,0,100000,1],R[BIG,1.,0,0,100000,1]; say('D2',a[4]==b[1][2]>20,'a file with the factor x 1.4 trips as often as read off the unchanged one: %d and %d'%(a[4],b[1][2]))
    say('D3',all(.05<T[z,0,1.][0]<.4 for z in NZ),'the noise chosen trips the detector as often as the logged flag does at light load'); now=[T[z,0,1.][1] for z in NZ]
    say('D4',all(T[z,0,g][1][j]<=T[z,0,h][1][j] for z in NZ for h,g in zip(FAC,FAC[1:]) for j in range(len(SIZE))),'every step up in the factor hides more')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
