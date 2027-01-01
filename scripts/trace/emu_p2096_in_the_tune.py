#!/usr/bin/env python3
"""Row 326: can P2096 / P2097 come in the tune?  20.19e with the rear trim off (as flashed) or on, and the two codes off (as flashed) or on, in memory only; front sensor 5 % rich or lean for 5 minutes (the watched value needs 290 s to get there).
The marks of the code are read from memory: the list `said` of fast_emu.py notes every CALL of 0x09ED90, also for codes that are switched off.  About 2 minutes."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum
T='20.19e'; EN={'P2096':0x9A770+70,'P2097':0x9A770+77}
def rom(trim,on):
    r=bytearray(M.ROMS[T]); s=M.ROMS['stock']
    if trim:
        for a in(0x0357C8,0x035FFC): r[a:a+8]=s[a:a+8]
    if on:
        for a in EN.values(): r[a]=1
    return bytes(rom_checksum.fix(r))
for t in(0,1):
    for o in(0,1): M.ROMS['trim%d code%d'%(t,o)]=rom(t,o)
from emu_ageing_front_sensor import Aged
def marks(c,code):
    n={'P2096':70,'P2097':77}[code]; s=c.rom[0x9A834+20*n+2]
    return dict(called=code in{x for _,x in c.said(0)},drive=c.b(0xAD52+s),last=c.b(0x3836+2*s),stored=c.b(0x3B06+2*s),trips=c.rom[0x9A834+20*n+7])
def one(k):
    n,off=k; c=Aged(n,2000,.6,off,0).warm(); far=[0.,0.]; first=[None,None]
    def e(cc,t):
        if t%256==0:
            v=c.f(0x318C); far[0]=min(far[0],v); far[1]=max(far[1],v)
            for i,(a,b) in enumerate(((v<=-.024,0),(v>=.028,0))):
                if a and first[i] is None: first[i]=t//1000
    c.run(300000,e); return k,[round(x,4) for x in far],first,round(c.f(0x7904),4),{q:marks(c,q) for q in EN},dict(c.e.bad)
if __name__=='__main__':
    K=[('trim%d code%d'%(t,o),d) for t in(0,1) for o in(0,1) for d in(-.05,.05)]
    with Pool(8) as p: Z=p.map(one,K,1)
    G={k:(f,w,t,m) for k,f,w,t,m,_ in Z}; ok=[]
    print('20.19e with, front sensor error | [318C] lowest, highest | s when past -0.024, +0.028 | [7904] | marks')
    for k,(f,w,t,m) in G.items(): print('  ',*k,'|',*f,'|',*w,'|',t,'|',m)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    hit=lambda m:bool(m['stored'] or m['drive'] or m['last'])
    say('T0',not any(z[-1] for z in Z),'every function ran')
    say('T1',all(M.ROMS[T][a]==0 and M.ROMS['20.19c'][a]==0 and M.ROMS['stock'][a]==1 for a in EN.values()),'both switches are 0 in 20.19c and 20.19e and 1 in stock')
    say('T2',all(f==[0,0] and not any(v['called'] or hit(v) for v in m.values()) for k,(f,_,_,m) in G.items() if 'trim0' in k[0]),'trim off: [318C] stays 0, so nothing comes even with the codes switched on')
    a,b=G['trim1 code0',-.05][3]['P2096'],G['trim1 code1',-.05][3]['P2096']
    say('T3',a['called'] and not hit(a),'trim on, code off: the test fails and calls 0x09ED90, which leaves no mark: %s'%a)
    say('T4',b['called'] and hit(b),'trim on, code on: P2096 leaves marks: %s'%b)
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
