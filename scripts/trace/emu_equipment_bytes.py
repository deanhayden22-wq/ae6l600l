#!/usr/bin/env python3
"""Row 363: do the equipment bytes 0x0C3038 and 0x0C3039 (02 02) change anything?  The whole program of copies of 20.19e in memory with other values there, from start-up over idle, cruise, a pull and a lift; then every byte of RAM against the untouched file.
The first byte, 0x0C3037, is read by the anti-theft area.  That area is left alone in this project (item 241), so the byte is not varied here."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,rom_checksum
from emu_knock_whole_program import volts
BASE=W.M.ROMS['20.19e']; VAL=((3,2,2),(3,2,2),(3,0,0),(3,1,1),(3,3,3),(3,4,4),(3,255,255)); FLAGS=range(0x61E5,0x61F1)                       # two copies and the ten flags
def run(k):
    i,v=k; r=bytearray(BASE); r[0xC3037:0xC303A]=bytes(v); c=W.Car('20.19e',dict(rpm=900.,pedal=.9,map=250.,maf=1.4,speed=0.),rom=bytes(rom_checksum.fix(r)),force={0x6354:90.}); S=[]; s=lambda:S.append(bytes(c.e.c.ram[a] for a in range(0xC000)))
    c.drive(8000); s()
    for st,ms in((dict(rpm=2600.,pedal=1.5,map=480.,maf=volts('20.19e',28.),speed=100.),6000),(dict(rpm=4200.,pedal=4.3,map=1500.,maf=volts('20.19e',190.),speed=110.),4000),(dict(rpm=3200.,pedal=.9,map=180.,maf=1.5,speed=90.),3000)): c.state(st); c.drive(ms); s()
    return i,v,S,sorted({q for t,q in c.said(0)}),dict(c.e.bad)
if __name__=='__main__':
    with Pool(7) as p: R=p.map(run,list(enumerate(VAL)),1)
    a=R[0]; print('values of 0x0C3037, 38, 39 | the ten flags [61E7]..[61F0] | RAM bytes that differ from the untouched file, flags left out: idle, cruise, pull, lift | codes'); ok=[]; D=[]
    for i,v,S,c,b in R:
        d=[[x for x in range(0xC000) if S[j][x]!=a[2][j][x] and x not in FLAGS] for j in range(4)]; D.append(d); print('  ',*v,'|',S[3][0x61E7:0x61F1].hex(' '),'|',*[len(x) for x in d],'|',c,'  first:' if any(d) else '',' '.join('%04X'%x for x in sorted({y for z in d for y in z})[:12]))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('B0',not any(r[4] for r in R),'every function ran'); say('B1',not any(D[1]),'the same file twice gives the same RAM')
    say('B2',len({r[2][3][0x61E7:0x61F1] for r in R})>=3,'the values do reach the flags'); say('B3',not any(x for d in D for x in d),'no other byte of RAM changes for any of %d other settings'%(len(VAL)-2))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
