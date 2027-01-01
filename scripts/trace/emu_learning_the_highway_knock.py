#!/usr/bin/env python3
"""Row 407: what if the learned knock table (FLKC) worked from load 0.90 instead of 1.25?  Copies of 20.19e with "Fine Correction Range (Load)" 0.85 / 0.90 and with the first column border at 0.9, 1.2, 1.7, 2.2.
Knock as on the December highway: one hit at 3300 rpm, load 1.0; then hits by chance at the logged rate (0.33 incidents a minute, 1 to 2 hits each); then a burst.  Nothing in rom/ is changed."""
import os,random,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K,rom_checksum
M=K.M; E=M.ROMS['20.19e']
def ed(*q):
    r=bytearray(E)
    for a,v in q: struct.pack_into('>f',r,a,v)
    return bytes(rom_checksum.fix(r))
RG=((0xD2F7C,.85),(0xD2F80,.90)); CO=((0xD2F28,.9),(0xD2F2C,1.2),(0xD2F30,1.7),(0xD2F34,2.2)); M.ROMS['range']=ed(*RG); M.ROMS['range and columns']=ed(*RG,*CO); N=('20.19e','range','range and columns')
def car(n,rpm=3300,load=1.): c=K.Knock(n,3300,2.); c.hold(0x6354,4,0x42B40000); c.drive(8000); c.at(rpm,load); c.drive(25000); return c        # first boost, so that IAM counts as confirmed (byte [3244] = 5)
def one(k):
    n,load,hits=k; c=car(n,3300,load); t=c.f(0x7E90); c.hits(hits); o=K.follow(c,25000); low=min(a[1]+a[2] for a in o); back=next((a[0] for a in o if a[0]>0 and a[0]>min(b[0] for b in o if b[1]+b[2]==low) and a[1]+a[2]>-.01),None)
    return k,low,min(a[1] for a in o),min(a[2] for a in o),min(a[3] for a in o),back,c.grid(),round(t,2),dict(c.e.bad)
def long(k):
    """ten minutes of cruise with hits by chance; the mean of FBKC + FLKC and how long it was under -0.3"""
    n,seed=k; R=random.Random(seed); c=car(n); ev=[]; t=0.
    while 1:
        t+=R.expovariate(.33)*60
        if t>600: break
        ev.append((t,R.choice((1,1,2))))
    s=[0.,0,0.]; t0=c.t; ev=ev[::-1]
    def f(cc,t):
        if ev and (t-t0)/1000>=ev[-1][0]: cc.hits(ev.pop()[1])
        v=cc.f(0x81F0)+cc.f(0x828C); s[0]+=v; s[1]+=1; s[2]+=v<-.3
    h=len(ev); c.drive(600000,f); return k,h,s[0]/s[1],100*s[2]/s[1],c.grid(),c.f(0x3234),dict(c.e.bad)
def move(n):
    """a hit at load 1.0, at once down to load 0.6 for a minute, then back: is anything kept?"""
    c=car(n); c.hits(1); c.drive(200); a=c.terms(); c.at(3300,.6); c.drive(60000); b=c.terms(); c.at(3300,1.); c.drive(400); return n,a,b,c.terms()
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    with Pool(11) as p: Z=p.map(job,[(long,(n,s)) for s in(1,2,3) for n in N]+[(one,(n,l,h)) for n in N for l in(1.,1.15) for h in(1,3,5)]+[(move,n) for n in N],1)
    G=lambda f:{z[0]:z[1:] for q,z in Z if q==f.__name__}; O,L,V=G(one),G(long),G(move)
    print('copy, load, hits | lowest FBKC + FLKC, FBKC, FLKC, IAM | back to 0 after ms | cells not 0 at the end | timing before'); [print('  ',*k,'|',*['%.2f'%x for x in v[:4]],'|',v[4],'|',v[5],'|',v[6]) for k,v in O.items()]
    print('ten minutes at the logged rate: copy, dice | incidents | mean FBKC + FLKC | share of time under -0.3 | cells, IAM'); [print('  ',*k,'| %d | %.3f | %.1f %% |'%v[:3],v[3],round(v[4],3)) for k,v in L.items()]
    print('hit, then a minute at load 0.6, then back: (FBKC, FLKC, IAM) after the hit, at 0.6, back at 1.0'); [print('  ',k,'|',*v) for k,v in V.items()]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('L0',not any(v[-1] for v in list(O.values())+list(L.values())),'every function ran'); say('L1',all(O['20.19e',l,1][2]==0 for l in(1.,1.15)) and all(O[n,l,1][2]<-.5 for n in N[1:] for l in(1.,1.15)),'only the copies learn at load 1.0 and 1.15')
    say('L2',all(abs(v[1])<.15 for v in L.values()),'at the logged rate the mean timing taken off stays under 0.15 degrees in every copy'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
