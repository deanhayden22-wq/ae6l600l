#!/usr/bin/env python3
"""Row 321: the rpm limits of the learned knock table moved in copies of 20.19e in memory, in the whole program.  Nothing in rom/ is changed.  About 1 minute.
"last two": 4000, 4600 -> 4600, 5600 (the five lower rows keep their meaning).  "all up": 2200, 2800, 3400, 4000, 4600, 5600 (every row gets another meaning)."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum
def copy(*lim):
    r=bytearray(M.ROMS['20.19e']); r[0xD2F0C:0xD2F0C+24]=struct.pack('>6f',*lim); return bytes(rom_checksum.fix(r))
V={'20.19e':(1600,2200,2800,3400,4000,4600),'last two':(1600,2200,2800,3400,4600,5600),'all up':(2200,2800,3400,4000,4600,5600)}
for n in list(V)[1:]: M.ROMS[n]=copy(*V[n])
from emu_knock_whole_program import Knock
LOAD=2.6
def spread(n):
    """three knocks at 4800 rpm, then the learned timing at each rpm"""
    c=Knock(n,4800,LOAD); c.drive(6000); c.hits(3); c.drive(1000); g=c.grid(); o={}
    for r in(4300,4800,5300,5900,6400): c.at(r,LOAD); c.drive(1500); o[r]=(c.terms()[1],c.b(0x8298))
    c.at(4800,LOAD); c.drive(1500); c.hits(1); c.drive(200); return n,g,o,dict(c.e.bad)
def old(n):
    """each cell filled with its own number under the old limits (-1.0 - row/10); what the ROM then takes at each rpm"""
    c=Knock(n,5000,LOAD); c.drive(8000)          # first run after a blank kept RAM: the ROM empties the table once here (mode [3244] becomes 5)
    c.at(1300,LOAD); c.drive(1500); mode=c.b(0x3244)
    for i in range(35): c.e.call(0xBDBCC,regs={4:0xFFFF0000|0x3248+8*i},fregs={4:-1.-(i//5)/10})
    o={}
    for r in(1300,1900,2500,3100,3700,4300,5000,6000): c.at(r,LOAD); c.drive(1500); o[r]=(c.terms()[1],c.b(0x8298)//5)
    return n,o,mode,dict(c.e.bad)
if __name__=='__main__':
    with Pool(6) as p: A=p.map_async(spread,V,1); B=p.map_async(old,V,1); A,B=A.get(),B.get()
    ok=[]; a={n:o for n,_,o,_ in A}; b={n:o for n,o,*_ in B}
    print('three knocks at 4800 rpm, load 2.6: grid | learned timing, cell at each rpm'); [print('  %-9s'%n,g,'|',o) for n,g,o,_ in A]
    print('cells filled as learned under the old limits (row 0 -1.0, row 1 -1.1 ... row 6 -1.6): what is used, row, at each rpm'); [print('  %-9s'%n,'mode',m,o) for n,o,m,_ in B]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('L0',not any(z[-1] for z in A+B),'every function ran')
    say('L1',a['20.19e'][5900][0]<-1 and a['20.19e'][6400][0]<-1,'as is: knock at 4800 also takes %.2f off at 5900 and %.2f at 6400 rpm (it comes back by 0.25 at a time while no knock is heard)'%(a['20.19e'][5900][0],a['20.19e'][6400][0]))
    say('L2',a['last two'][5900][0]==0 and a['last two'][5300][0]<-2,'limit at 5600: %.2f at 5300 and 0 at 5900 rpm; learning and use follow the table'%a['last two'][5300][0])
    say('L3',all(b['last two'][r]==b['20.19e'][r] for r in(1300,1900,2500,3100,3700)) and b['last two'][5000][1]==5 and b['last two'][5000][0]<0,'"last two": old values keep their place up to 4000 rpm; 4600 to 5600 takes over what was learned at 4000 to 4600')
    say('L4',all(b['all up'][r][1]==b['20.19e'][r][1]-1 for r in(1900,2500,3100,3700,4300,5000)),'"all up": from 1600 to 5600 rpm the value learned one row lower is used')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
