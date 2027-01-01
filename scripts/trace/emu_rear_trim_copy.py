#!/usr/bin/env python3
"""Row 315: the rear oxygen trim switched on again in a copy of 20.19e in memory (0x0357C8 / CC and 0x035FFC / 0x036000 as in stock).  Nothing in rom/ is changed.  About 5 minutes."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum
def copy():
    r=bytearray(M.ROMS['20.19e']); s=M.ROMS['stock']
    for a,n in((0x0357C8,8),(0x035FFC,8)): r[a:a+n]=s[a:a+n]
    return bytes(rom_checksum.fix(r))
N='20.19e, rear trim on'; M.ROMS[N]=copy()
from emu_ageing_front_sensor import Aged,QUIET
QUIET=QUIET|{'P0230'}
def one(k):
    n,rpm,load,off=k; c=Aged(n,rpm,load,off,0).warm(); o=[]; q=[]; t0=c.t
    def each(cc,t):
        q.append(c.lam)
        if (t-t0)%60000==0: o.append((sum(q)/len(q),*c.trims(),c.f(0x77C8),c.rv,c.f(0x7904),c.f(0x318C))); q.clear()
    c.run(300000,each); l=c.learned(); c.go(4500,2.4); c.run(5000)
    return k,o,l,(round(c.lam,3),round(14.7/c.f(0x7310),2),round(c.f(0x7E90),1),round(c.f(0x7904),4)),sorted({x for t,x in c.said(0)}-QUIET),dict(c.e.bad)
if __name__=='__main__':
    P=((2000,.6),(2800,.6),(2500,.3)); K=[(n,*p,o) for n in('20.19e',N) for p,o in((P[0],0),(P[0],-.05),(P[0],.05),(P[0],.02),(P[1],0),(P[2],0))]
    with Pool(9) as p: Z=p.map(one,K,1)
    R={k:(o,l,f) for k,o,l,f,*_ in Z}; ok=[]
    print('rom, rpm, load, sensor error | after 1, 3, 5 min: true lambda, AFC, AFL, target, rear volts, rear trim, its kept centre | learned | full pedal after it: lambda, command, timing, rear trim | codes')
    for k,o,l,f,s,_ in Z: print('  ',*k,'|',' | '.join('%.3f %.1f %.1f %.3f %.2f %.4f %.4f'%o[i] for i in(0,2,4)),'|',l,'|',*f,'|',s)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    e=lambda n,p,o,i=4:R[(n,*p,o)][0][i][0]
    say('R0',not any(z[-1] for z in Z),'every function ran')
    say('R1',abs(e(N,P[0],-.05)-1)<.01 and e('20.19e',P[0],-.05)>1.03,'sensor 5 %% rich: true lambda after 5 min %.3f with the trim, %.3f without'%(e(N,P[0],-.05),e('20.19e',P[0],-.05)))
    say('R2',e(N,P[0],.05)-e('20.19e',P[0],.05)<.02,'sensor 5 %% lean: %.3f with, %.3f without: slow'%(e(N,P[0],.05),e('20.19e',P[0],.05)))
    say('R3',all(abs(e(N,p,0)-e('20.19e',p,0))<.012 for p in P),'sensor right: the trim moves cruise by '+str([round(e(N,p,0)-e('20.19e',p,0),3) for p in P]))
    say('R4',all(R[(N,*k[1:])][2][1:3]==R[('20.19e',*k[1:])][2][1:3] for k in K),'command and timing at full pedal are the same')
    w={k:s for k,_,_,_,s,_ in Z if s}; say('R5',w=={(N,*P[0],-.05):['P2096']},'the only test that fails is P2096 (too lean by the rear sensor; switched off in the tune, so no code: item 513), with the trim on and the front sensor 5 %% rich: %s'%w)
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
