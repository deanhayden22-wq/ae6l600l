#!/usr/bin/env python3
"""Item 532: the ECU counts knocks per cylinder in bytes [81AD] [81AE] [81AF] [81B0] = cylinder 1, 2, 3, 4 (pointer table 0x063E78, 0x043E88..0x043ECE).
Whole program with knocks put in on chosen half turns; the firing slot, which 0x043750 copies from [4308] to [81AC] in the same call that sets the knock flag (043768, 043774), is put in with the flag."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as E
CNT=(0x81AD,0x81AE,0x81AF,0x81B0); FIRE=(1,3,2,4)
def one(k):
    name,rpm,load,pat,n,start=k; c=E.Knock(name,rpm,load); e=c.e; go=e.go
    def g(l,r4=None):
        if l is e.crank: e.put(0x4308,1,(c.half+1)%4); e.put(0x81AC,1,(c.half+1)%4)
        go(l,r4)
    e.go=g; c.drive(5000); z=[c.b(a) for a in CNT]
    if start: e.put(CNT[FIRE[(c.half+1)%4]-1],1,start)
    h=c.half+1; c.knock={h+i*max(pat)+p for i in range(n) for p in pat[:-1]}; want=[0]*4; w=[0]*4
    for q in sorted(c.knock):
        if q-1 not in c.knock: want[FIRE[q%4]-1]+=1
    if start: z[FIRE[h%4]-1]=start
    low=[0.]; c.drive(int(30000/rpm*(n*max(pat)+4)),lambda cc,t:low.append(cc.f(0x81F0)+cc.f(0x828C))); got=[(c.b(a)-y)%256 for a,y in zip(CNT,z)]; c.drive(3000); return k,want,got,round(min(low),1),[c.b(a) for a in CNT],dict(e.bad)
# pattern: offsets in half turns, last number = length of the pattern
K=[('20.19e',3200,1.5,(0,4),5,0),('20.19e',3200,1.5,(0,5),8,0),('20.19c',3200,1.5,(0,7),8,0),('stock',3200,1.5,(0,3),8,0),('20.19e',2000,.6,(0,9),6,0),('20.19e',5000,2.3,(0,6),7,0),('20.19e',3200,1.5,(0,1,8),4,0),('20.19e',6400,2.3,(0,5),6,0),('20.19e',3200,1.5,(0,4),3,253)]
if __name__=='__main__':
    T=[struct.unpack_from('>4I',E.M.ROMS[n],0x63E78) for n in('stock','20.19c','20.19e')]
    with Pool(9) as p: R=p.map(one,K,1)
    bump=R[8][4]
    print('rom, rpm, load, knock pattern in half turns, times, start value | knocks put in, cylinder 1 2 3 4 | counters went up by | lowest FBKC + FLKC | counters 3 s later')
    for r in R: print('  ',*r[0],'|',r[1],'|',r[2],'|',r[3],'|',r[4])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('N0',not any(r[5] for r in R),'every function ran')
    say('N1',all(t==(0xFFFF81AD,0xFFFF81AF,0xFFFF81AE,0xFFFF81B0) for t in T),'slots 0 1 2 3 count in [81AD] [81AF] [81AE] [81B0] in stock, 20.19c and 20.19e: with slots = cylinder 1 3 2 4 (item 441) the bytes are cylinder 1 2 3 4 in order')
    say('N2',all(r[1]==r[2] for r in R[:8]),'every knock is counted for its cylinder; two in neighbouring half turns count once, for the first')
    say('N3',R[7][3]==0 and sum(R[7][2])==6,'also where FBKC and FLKC no longer answer (6400 rpm): %s, correction %s'%(R[7][2],R[7][3]))
    say('N4',max(bump)<3 and sum(bump)>0,'the count runs to 254 and starts again at 0: start 253, three knocks, then %s'%bump)
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
