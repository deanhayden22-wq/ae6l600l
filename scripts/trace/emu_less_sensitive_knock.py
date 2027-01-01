#!/usr/bin/env python3
"""Row 424: what would a less sensitive knock detector hide?  The detector 0x043782 written in numpy (many engines side by side), proven against the ROM routine, then fed with made-up signals:
a steady level with normally spread noise of s counts (32 counts = twice the signal), and knocks that lift one firing to r times the normal signal.
K is the threshold factor (tables 0x0D5C5C.. of the four cylinders, 3.45 to 3.60), FL the least spread (0x0AE290, 10 counts at 1600 to 4800 rpm).  What the real signal and real knocks look like has never been logged.  Nothing in rom/ is changed."""
import os,struct,sys
import numpy as np
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import sh2e_emu as E,desc_types as T
rom=open(os.path.join(H,'..','..','rom','AE5L600L 20g rev 20.19e.bin'),'rb').read(); f=lambda a:struct.unpack_from('>f',rom,a)[0]
TMIN,TMAX=f(0xD2D88),f(0xD2D8C); R=lambda a:0xFFFF0000|a; RPM=3200.
class Det:
    """n engines; fire(c, S) = one firing of cylinder slot c with signal S in counts; returns flag and margin left (threshold - S).  Steady-rpm gains (item 148)."""
    def __init__(s,n,level,K=3.55,FL=10.): z=lambda v:np.full(n,float(v)); s.K,s.FL=K,FL; s.acc=[z(0) for _ in range(4)]; s.base=[z(level) for _ in range(4)]; s.dev=[z(max(10,FL)) for _ in range(4)]; s.flt=z(level); s.r=z(0)
    def fire(s,c,S):
        b0,d0=s.base[c],s.dev[c]; inc=np.maximum(1.,np.minimum(np.abs(S-b0)*.0625,np.abs(s.r))); s.acc[c]=s.acc[c]+inc*np.sign(S-b0); ins=(S>b0-d0)&(S<=b0)
        s.dev[c]=np.clip(d0+np.where(ins,-2*.05,.05)*inc,s.FL,24.); s.flt=s.flt+.02*(S-s.flt); s.base[c]=np.maximum(0.,s.acc[c]+s.flt); s.r=s.r+.0625*((S-s.flt)-s.r)
        eff=np.where(s.dev[c]>16,32-s.dev[c],s.dev[c]); s.thr=np.clip(s.base[c]+s.K*eff,TMIN,TMAX); return S>=s.thr
def against_rom(n=600,seed=3):
    """one engine, the ROM routine beside the numpy one on the same raw signal"""
    e=E.Emu(rom); [e.stub(a,r0=0) for a in(0x00317C,0x003190)]; rng=np.random.default_rng(seed); d=Det(1,150.); t=T.read_table(rom,0xAE284); X,Y=np.array(t['axes']['x']),np.array(t['values'])
    F=lambda a,v:e.ram_f32(R(a),float(v)); F(0x6624,RPM); F(0x63F8,1.1); e.ram_u16(R(0x67EC),4000); F(0x80FC,.0625); F(0x8100,.0500030517578125); F(0x8104,.02); F(0x813C,150.); F(0x8140,0.); F(0x8144,1.)
    for c in range(4): F(0x817C+4*c,150.); F(0x819C+4*c,0.); F(0x816C+4*c,10.); F(0x815C+4*c,16.); F(0x818C+4*c,50.); [e.ram_u8(R(a+c),0) for a in(0x81D0,0x81B6,0x81B2,0x81D4)]
    for a in(0x812C,0x8130,0x8134,0x8138,0x8148,0x814C,0x8150,0x8154,0x8158): F(a,0.)
    for a in(0x81BA,0x81BB,0x81BC): e.ram_u8(R(a),0)
    w=0.; same=0; hits=0
    for i in range(n):
        c=i%4; S=150+10*rng.standard_normal()+(60 if i%11==5 else 0); x=float(np.interp(S,Y[2:],X[2:])); F(0x4304,x); e.ram_u8(R(0x81AC),c); e.call(0x043782); k=d.fire(c,np.array([e.read_f32(R(0x8138))]))[0]
        g=e.read_u8(R(0x81BA)); same+=g==int(k); hits+=g; w=max(w,abs(e.read_f32(R(0x8154))-d.thr[0]))
    return same,n,hits,w
def noise(s,K,FL=10.,n=4000,T_=3000,seed=1,tails=False):
    """trips per 1000 firings without any knock; tails: a few firings far out (Student's t, 5), the same spread"""
    rng=np.random.default_rng(seed); d=Det(n,150.,K,FL); k=0
    for i in range(T_):
        q=d.fire(i%4,150+s*(rng.standard_t(5,n)/1.291 if tails else rng.standard_normal(n)))
        if i>=1000: k+=int(q.sum())
    return 1000*k/(n*(T_-1000))
def seen(s,K,rs,FL=10.,n=4000,seed=2):
    """share of single knocks of r times the normal signal that are seen, after 1500 firings without one"""
    rng=np.random.default_rng(seed); d=Det(n,150.,K,FL)
    for i in range(1500): d.fire(i%4,150+s*rng.standard_normal(n))
    L=150+s*rng.standard_normal(n); import copy; return [float(copy.deepcopy(d).fire(0,L+32*np.log2(r)).mean()) for r in rs]
def row(s,K,r,every,FL=10.,n=1000,m=80,seed=4):
    """one cylinder knocks at every 'every'th of its own firings: knocks seen of the first 10 and of the last 20 of m"""
    rng=np.random.default_rng(seed); d=Det(n,150.,K,FL); o=[]
    for i in range(1200): d.fire(i%4,150+s*rng.standard_normal(n))
    for j in range(m*every):
        for c in range(4):
            hit=c==0 and j%every==0; q=d.fire(c,150+s*rng.standard_normal(n)+(32*np.log2(r) if hit else 0))
            if hit: o.append(q.mean())
    return 10*float(np.mean(o[:10])),20*float(np.mean(o[-20:]))
def rom_thresholds(edit):
    """threshold less baseline at loads, straight from the ROM routine, with the lower load plane of the four tables multiplied by edit"""
    r=bytearray(rom)
    for rec in(0xAE6D4,0xAE6E8,0xAE6FC,0xAE710):
        a=struct.unpack_from('>I',rom,rec+12)[0]
        for i in range(18): struct.pack_into('>f',r,a+4*i,f(a+4*i)*edit)
    o=[]
    for load in(.8,1.,1.1,1.3,1.5,1.8,2.2,2.8):
        e=E.Emu(bytes(r)); [e.stub(a,r0=0) for a in(0x00317C,0x003190)]
        for a,v in((0x6624,RPM),(0x63F8,load),(0x80FC,.0625),(0x8100,0.),(0x8104,.02),(0x813C,150.),(0x8140,0.),(0x817C,150.),(0x819C,0.),(0x816C,10.),(0x815C,16.),(0x4304,.126)): e.ram_f32(R(a),v)
        e.ram_u16(R(0x67EC),4000); [e.ram_u8(R(a),0) for a in(0x81AC,0x81D0,0x81B6,0x81B2,0x81D4)]; e.call(0x043782); o.append((load,(e.read_f32(R(0x8154))-e.read_f32(R(0x8148)))))
    return o
if __name__=='__main__':
    same,n,hits,w=against_rom(); print('numpy against the ROM routine: %d of %d firings the same flag (%d flagged), threshold off by %.3f counts at most'%(same,n,hits,w)); print('threshold limits %.0f to %.0f counts'%(TMIN,TMAX))
    KS=(3.55,3.9,4.25,4.6,5.); rs=(1.8,2.,2.2,2.4,2.6,3.,3.5,4.); N={(s,K):noise(s,K) for s in(8.,9.,10.,12.,14.,16.) for K in KS[:3]}; TL={(s,K):noise(s,K,tails=True) for s in(6.,8.,10.) for K in KS[:3]}
    print('trips per 1000 firings without knock | noise s, counts: K 3.55, 3.90, 4.25'); [print('   %4.0f | %.3f %.3f %.3f'%(s,*(N[s,K] for K in KS[:3]))) for s in(8.,9.,10.,12.,14.,16.)]; print('   the same with a few firings far out'); [print('   %4.0f | %.3f %.3f %.3f'%(s,*(TL[s,K] for K in KS[:3]))) for s in(6.,8.,10.)]
    print('share of single knocks seen, noise 9 counts | r =',*rs); G={K:seen(9.,K,rs) for K in KS}; [print('   K %.2f (sure from about x%.2f) |'%(K,2**(K*10/32)),' '.join('%3.0f'%(100*v) for v in G[K])) for K in KS]; G13=seen(9.,3.55,rs,13.); print('   K 3.55, least spread 13 instead of 10 |',' '.join('%3.0f'%(100*v) for v in G13))
    print('one cylinder knocking again and again, noise 9: seen of the first 10 / of the last 20 of 80 | every firing of that cylinder, every 4th'); Q={}
    for r in(2.5,3.,4.):
        for K in(3.55,4.25): Q[r,K]=(row(9.,K,r,1),row(9.,K,r,4)); print('   x%.1f, K %.2f | %4.1f / %4.1f | %4.1f / %4.1f'%(r,K,*Q[r,K][0],*Q[r,K][1]))
    Z0,Z=rom_thresholds(1.),rom_thresholds(1.2); print('only the lower load plane 20 % up: threshold over the baseline now > then, counts |',' '.join('load %.1f: %.1f > %.1f;'%(a[0],a[1],b[1]) for a,b in zip(Z0,Z)))
    ok=[]
    def say(n_,c,t): ok.append(bool(c)); print(n_,'PASS' if c else 'FAIL',t)
    say('D1',same==n and w<.1 and hits>5,'the numpy detector is the ROM routine'); say('D2',N[10.,3.55]>.06 and N[16.,3.55]>.2 and TL[10.,3.55]>.38,'noise alone can give the 0.06 to 0.38 trips per 1000 firings of the logs (item 596)')
    say('D3',all(N[s,4.25]<.25*N[s,3.55] for s in(9.,10.,12.)),'a factor 20 %% higher takes off more than three quarters of them if the noise is normally spread; with a few firings far out only %.0f %%'%(100-100*TL[10.,4.25]/TL[10.,3.55])); say('D4',G[4.25][3]<.6*G[3.55][3] and G[4.25][-1]>.95,'it halves what is seen of knocks of 2.4 times the signal and keeps nearly all of 4 times')
    say('D5',abs(Z[6][1]-Z0[6][1])<.01 and abs(Z[7][1]-Z0[7][1])<.01 and Z[0][1]>1.19*Z0[0][1],'raised in the lower load plane only, nothing changes from load 2.2 up'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
