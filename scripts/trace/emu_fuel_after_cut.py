#!/usr/bin/env python3
"""Row 302: a coasting fuel cut in the whole program and the fuel after it.  Front lambda and rear sensor volts are given: lean during the cut, back a given time after the first pulse."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,emu_editor_limits as M,rom_checksum
from emu_cold_engine_pull import st
import struct
T=('20.19e','20.19c','stock')
def run(k):
    n,cut,sensor,pedal,off=k; rom=None
    if off:
        rom=bytearray(M.ROMS[n]); rom[0xCC410:0xCC420]=bytes(16); rom=bytes(rom_checksum.fix(rom))
    c=W.Car(n,st(n,2800,.5,1.5,60),force={0x6354:90.},**({'rom':rom} if rom else {}))
    def hold(a,v,l=4): b=struct.unpack('>I',struct.pack('>f',v))[0] if l==4 else v; c.e.c.flen[a]=l; c.e.c.fval[a]=b; c.e.put(a,l,b)
    hold(0x36E8,0x01FE,2); hold(0x6552,1,1); hold(0x653C,1.); hold(0x43FC,.6); c.drive(48000)
    t0=c.t; back=None; first=None; o=[]; was=False; c.state(st(n,2800,.2,.95,60)); on=[None,None]
    def f(cc,t):
        nonlocal back,was,first
        e=t-t0; off=c.f(0x7D94)<1
        if e%40==0:
            r=2800-900*min(1,e/cut) if e<cut else 1900; q=back is not None and pedal
            cc.state(st(n,max(r,1500.) if back is None else 1700.,.4 if q else .2,1.4 if q else .95,45))
            if back is None and e>=cut+1500: cc.state(st(n,1500.,.2,.95,40))
        if off and first is None: first=t
        if first and t==first+400: hold(0x653C,1.4); hold(0x43FC,.05)
        if back is None and first and not off and t>first+200: back=t
        if back is not None and sensor and t==back+sensor: hold(0x653C,.95)
        x=c.f(0x7BCC)
        if x>.1 and on[0] is None: on[0]=t-first
        if back is not None and x<.01 and on[1] is None: on[1]=(t-back)/1000
        if back is not None and (t-back) in(20,200,400,600,800,1000,1500,2000,2500): o.append((t-back,round(14.7/c.f(0x7310),2),c.b(0x7464),c.b(0x7448)))
    c.drive(cut+6000,f); return k,(back-first if back and first else None),on,o,dict(c.e.bad)
if __name__=='__main__':
    K=[(n,cut,s,p,o) for n in T for cut,s,p,o in((3000,600,0,0),(3000,0,0,0),(3000,600,1,0),(3000,0,1,0),(1000,600,0,0),(3000,600,0,1))]
    with Pool(9) as p: R={k:x for k,*x in p.map(run,K,1)}
    print('rom, coasting ms, front sensor back after ms (0 = never), pedal pressed, the four words set to 0 | cut lasted ms | 15 % on after ms of cut, off s after the return | (ms after the return, commanded AFR, hold count, closed loop)')
    for k,x in R.items(): print('  ',*k,'|',x[0],'|',*x[1],'|',*x[2])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('F0',not any(x[3] for x in R.values()),'every function ran')
    say('F1',all(x[2][0][1]==12.68 for k,x in R.items() if not k[4]),'fuel comes back 15 % rich (12.68 commanded), in every ROM, also after a short cut')
    say('F2',all(.55<R[n,3000,600,p,0][1][1]<.7 for n in T for p in(0,1)),'it ends as soon as the front sensor has come back from lean (given: after 0.6 s)')
    say('F3',all(2.3<R[n,3000,0,0,0][1][1]<2.7 and .9<R[n,3000,0,1,0][1][1]<1.2 for n in T),'without that it ends by itself: about 2.5 s with the pedal up at 1500 to 1700 rpm, 1.1 s with the pedal down')
    say('F4',all(R[n,3000,600,0,1][2][0][1]>14.5 and R[n,3000,600,0,1][2][3][3]==0 for n in T),'with the four words 0x0CC410..41C at 0 the fuel comes back at the normal 14.56; closed loop waits just as long')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
