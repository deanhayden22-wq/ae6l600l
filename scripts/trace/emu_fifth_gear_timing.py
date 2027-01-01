#!/usr/bin/env python3
"""Row 337: "Timing Compensation Per Gear (5th)" in the whole 20.19e program: as it is, with its multiplier 0x0D2D48 at 1.0, and at -0.12, the factor the definition shows (copies in memory; rom/ is not changed)."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum
def put(**k):
    r=bytearray(M.ROMS['20.19e'])
    for a,v in k.items(): struct.pack_into('>f',r,int(a[1:],16),v)
    return bytes(rom_checksum.fix(r))
M.ROMS['x 1']=put(aD2D48=1.); M.ROMS['x -0.12']=put(aD2D48=-.12)
import emu_knock_whole_program as E
def ok(c): [c.hold(a,1,0) for a in(0x971C,0x9704)]   # vehicle speed and neutral switch without a fault, as on the car
def steady(k):
    n,g,rpm,load=k; c=E.Knock(n,rpm,load); ok(c); c.hold(0x6810,1,g); c.hold(0x6811,1,g); c.drive(5000); v=[]
    c.drive(400,lambda cc,t: v.append((c.f(0x7E90),c.f(0x80F0)))); t=[x[0] for x in v]; return k,round(sum(t)/len(t),2),round(min(x[1] for x in v),2),round(max(x[1] for x in v),2),c.b(0x6812)
def shift(n):
    c=E.Knock(n,3000,2.6); ok(c); c.hold(0x6810,1,4); c.hold(0x6811,1,4); c.drive(5000); t0=c.t; c.hold(0x6810,1,5); c.hold(0x6811,1,5); o=[]
    def f(cc,t):
        x=(c.b(0x6812),round(c.f(0x80F0),2))
        if not o or o[-1][1:]!=x: o.append((t-t0,)+x)
    c.drive(2000,f); return n,o
if __name__=='__main__':
    K=[(n,g,r,l) for n in('20.19e','x 1','x -0.12') for g,r,l in((5,3000,1.5),(5,3000,2.25),(5,3000,2.5),(5,3000,2.75),(5,4500,3.),(4,3000,2.75))]
    with Pool(8) as p: a=p.map_async(steady,K,1); b=p.map_async(shift,['x -0.12'],1); A,B=a.get(),b.get()
    print('copy, gear, rpm, load | total timing [7E90] | gear term [80F0] lowest, highest | gear byte [6812]'); [print('  ',*k,'|',*x) for k,*x in A]
    print('4th to 5th at load 2.6: (ms, [6812], [80F0])',B)
    good=[]; G={k:x for k,*x in A}; P=((5,3000,1.5),(5,3000,2.25),(5,3000,2.5),(5,3000,2.75),(5,4500,3.)); W=(0,-.54,-1.08,-1.32,-1.56)
    def say(n,c,t): good.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('G1',all(x[1]==x[2]==0 for k,x in G.items() if k[0]=='20.19e'),'as it is: no gear term in 20.19e')
    say('G2',all(abs(G[('x -0.12',)+p][1]-w)<.02 and -1.6<G[('x -0.12',)+p][0]-G[('20.19e',)+p][0]<.01 for p,w in zip(P,W)),'factor -0.12: the degrees the editor shows are taken OFF in 5th')
    say('G3',abs(G['x 1',5,4500,3.][0]-G['20.19e',5,4500,3.][0]-13)<.1,'factor 1.0: the raw cells 9 and 13 are ADDED, up to 13 degrees more timing')
    say('G4',all(G[n,4,3000,2.75][0]==G['20.19e',4,3000,2.75][0] for n in('x 1','x -0.12')),'4th gear does not change')
    say('G5',B[0][1][1][0]<520 and B[0][1][-1][2]==-1.18,'after a shift it starts half a second later')
    print('ALL PASS' if all(good) else 'FAIL',len(good)); sys.exit(not all(good))
