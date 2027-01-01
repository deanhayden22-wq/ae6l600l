#!/usr/bin/env python3
"""Row 331: the 1000 cc/min worksheet of docs/injector-rescale.md put into a copy of 20.19e in memory, then the whole program driven through the same states as with today's injectors.
Fuel = injector time without dead time x flow, given as today's ms.  The front sensor sees lambda = air / that fuel, so the trims answer.  Dead time is left as it is in both.  Nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,injector_rescale as I,rom_checksum,whole_car as W
from emu_fuel_learning_maf import Fuel
CC=1000.; K=I.FLOW_NUMERATOR/CC/4916; F={'uint8':'>B','uint16':'>H','float':'>f','int8':'>b','int16':'>h'}
def swap(groups):
    """groups: f = Injector Flow Scaling, 1 = times, 2 = axes, 4 = the numbers without a definition"""
    r=bytearray(M.ROMS['20.19e']); D=defs.load()
    def scale(a,st,n,k):
        w=struct.calcsize(F[st])
        for i in range(n): v=struct.unpack_from(F[st],r,a+i*w)[0]*k; struct.pack_into(F[st],r,a+i*w,v if st=='float' else round(v))
    if 'f' in groups: scale(I.FLOW_ADDR,'float',1,K)
    if '1' in groups:
        for n,_ in I.SCALE_DATA: t=D.get(n); scale(t.address,t.scaling.storagetype,t.n_cells,K)
    if '2' in groups:
        for n,_ in I.SCALE_AXIS: t=D.get(n); x=t.x_axis; scale(x.address,x.scaling.storagetype,len(x.read(M.ROMS['20.19e'])),K)
    if '4' in groups:
        for a,n,h,_ in I.UNDEFINED: scale(a,'float',n,K if h=='k' else 1/K)
    return bytes(rom_checksum.fix(r))
STEPS=[('cruise 2000',2000,.3,16000),('idle',850,.25,6000),('light 1600',1600,.14,4000),('cruise 3000',3000,.6,8000),('stab',3000,1.3,1500),('lift',2600,.12,1500),('back on',2600,.5,2500),('full 4000',4000,2.4,3000),('full 5500',5500,2.6,2500),('full 6500',6500,2.5,2500)]
def drive(g):
    k=K if g else 1.; W.M.ROMS['x'+g]=swap(g); W.M.ROMS.setdefault('20.19e',M.ROMS['20.19e']); c=Fuel('x'+g,2000,.3,flex=k); o={}; tip=[0.]; last=[0]
    def e(cc,t):
        n=c.b(0x7C5C)
        if n!=last[0]: tip[0]+=abs(n-last[0])*c.f(0x7C3C)/k if n else 0; last[0]=n
    for n,rpm,load,ms in STEPS:
        tip[0]=0; c.go(rpm,load); c.run(ms,e); a,b=c.trims(); o[n]=([c.f(0x7D94+4*i)/k/1000 for i in range(4)],a,b,c.lam,tip[0]/1000,c.f(0x8360),c.f(0x7BC4),c.f(0x7348)/k/1000)
    return g,o,dict(c.e.bad)
def crank(k):
    g,ect=k; c=W.Car('20.19e',dict(rpm=250.,pedal=.95,map=760.,maf=1.2,speed=0.),rom=swap(g)); e=c.e; b=lambda a,v:e.put(a,1,v); f=lambda a,v:e.put(a,4,struct.unpack('>I',struct.pack('>f',v))[0])
    for a in list(range(0x7268,0x7310))+list(range(0x3158,0x316A)): b(a,0)
    for a,v in((0x65F1,0),(0x726C,1),(0x726D,1),(0x65BD,1),(0x65C1,0),(0x65C5,0),(0x90BE,0),(0x90C1,0),(0x65F6,0),(0x8E98,0),(0x8368,0),(0x8369,0)): b(a,v)
    for a,v in((0x6350,ect),(0x6354,ect),(0x6624,250.),(0x620C,760.),(0x64D8,0.),(0x6364,20.),(0x4130,12.)): f(a,v)
    for x in(0x2F718,0x2F6E0,0x2FA94,0x2FB88,0x2FC5C,0x2FD42,0x2F974): e.call(x)
    return g,ect,c.f(0x72DC)/(K if g else 1)/1000
if __name__=='__main__':
    G=('','f','f12','f124'); T=(-10.,20.,80.)
    with Pool(8) as p: a=p.map_async(crank,[(g,t) for g in('','f','f124') for t in T]); Z=p.map(drive,G,1); Q={(g,t):v for g,t,v in a.get()}
    R={g:o for g,o,_ in Z}; N={'':'today','f':'flow scaling only','f12':'what ECUFlash can edit','f124':'the whole worksheet'}; ok=[]; pc=lambda a,b:100*(a/b-1)
    print('k = %.4f (550.7 to 1000 cc/min).  Fuel in ms of today\'s injector, cylinder 1; the rest in %% of today\'s fuel, cylinders 1 to 4'%K)
    for n,*_ in STEPS:
        print('  ',n,'| today %.2f ms, AFC %+.1f AFL %+.1f, lambda %.3f, tip-in %.2f ms'%(R[''][n][0][0],*R[''][n][1:5]))
        for g in G[1:]: x=R[g][n]; print('        ',N[g]+':',*['%+.1f'%pc(v,w) for v,w in zip(x[0],R[''][n][0])],'%% | AFC %+.1f AFL %+.1f, lambda %.3f, tip-in %.2f ms, pump flow estimate %.2f of today'%(*x[1:5],x[5]/max(1e-9,R[''][n][5])))
    print('cranking fuel, ms of today\'s injector at C:',*['%s: %s'%(N[g],[round(Q[g,t],1) for t in T]) for g in('','f','f124')],sep='\n   ')
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    w=R['f124']; e=max(abs(pc(v,z)) for n in w for v,z in zip(w[n][0],R[''][n][0]) if z>.05)
    say('S0',not any(b for *_,b in Z),'every function ran')
    say('S1',e<1.,'the whole worksheet: fuel within %.2f %% of today in every state and cylinder'%e)
    say('S2',max(abs(w[n][i]-R[''][n][i]) for n in w for i in(1,2))<.6 and all(abs(w[n][4]-R[''][n][4])<.05*max(.5,R[''][n][4]) for n in w),'the whole worksheet: trims within %.2f %%, tip-in fuel the same'%max(abs(w[n][i]-R[''][n][i]) for n in w for i in(1,2)))
    say('S3',all(abs(pc(Q['f124',t],Q['',t]))<1 and pc(Q['f',t],Q['',t])>70 for t in T),'cranking: same fuel with the worksheet, %s %% more with the flow scaling alone'%[round(pc(Q['f',t],Q['',t])) for t in T])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
