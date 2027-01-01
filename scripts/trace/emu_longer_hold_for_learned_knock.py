#!/usr/bin/env python3
"""Row 414: "Fine Correction Advance Delay" (0x0D29EE, now 90 passes of 8 ms = 0.72 s for each +0.25) made longer: 6 s, 60 s, 300 s.  Copies of 20.19e, 3500 rpm, load 2.2.
One knock and the way back; one knock every 20 s, ten times, as in repeated pulls that knock once each: learned cell, IAM, boost; then the same spot without knock.  Nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K,rom_checksum
M=K.M; E=M.ROMS['20.19e']; PASS={'0.72 s':90,'6 s':750,'60 s':7500,'300 s':37500}
def make(v): r=bytearray(E); struct.pack_into('>H',r,0xD29EE,v); return bytes(rom_checksum.fix(r))
for n,v in PASS.items(): M.ROMS[n]=make(v)
def car(n): c=K.Knock(n,3500,2.2); c.hold(0x6354,4,0x42B40000); c.drive(10000); return c
def one(n):
    c=car(n); c.hits(1); t0=c.t; c.drive(300); low=c.f(0x828C); h={}; last=[low]
    def f(cc,t):
        v=cc.f(0x828C)
        if abs(v-last[0])>.01: h.setdefault('first step back',(t-t0)/1000); last[0]=v
        if v>-.01: h.setdefault('gone',(t-t0)/1000)
    c.drive(60000 if PASS[n]<5000 else 100000,f); return n,low,h,c.f(0x828C),dict(c.e.bad)
def many(n):
    c=car(n); o=[]
    for i in range(10): c.hits(1); c.drive(300); a=c.terms(); c.drive(19700); o.append((a,c.terms(),c.b(0x5D07),round(c.f(0x5C98)),round(c.f(0x7E90),1)))
    low=min(z[0][1] for z in o); t0=c.t; end=[None]
    def f(cc,t):
        if end[0] is None and cc.f(0x828C)>-.01 and cc.f(0x3234)>.99: end[0]=(t-t0)/1000
    c.drive(60000,f); return n,o,low,end[0],c.terms(),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(job,[(many,n) for n in PASS]+[(one,n) for n in PASS],1)
    O={z[0]:z[1:] for f,z in Z if f=='one'}; Y={z[0]:z[1:] for f,z in Z if f=='many'}
    print('hold | one knock: FLKC, seconds to the first step back, until gone, FLKC at the end of the run'); [print('   %-7s| %.2f | %s | %.2f'%(n,v[0],v[1],v[2])) for n,v in O.items()]
    print('hold | one knock every 20 s, ten times: (FLKC right after, FLKC 20 s later, IAM, boost off byte, duty, timing)')
    for n,v in Y.items(): print('   %-7s|'%n,' '.join('%.2f>%.2f/%.2f/%d/%d/%.1f'%(a[1],b[1],b[2],off,du,ti) for a,b,off,du,ti in v[0])); print('           lowest %.2f; without knock back to 0 and IAM 1 after %s s; then (FBKC, FLKC, IAM)'%(v[1],v[2]),v[3])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('D0',not any(v[-1] for v in list(O.values())+list(Y.values())),'every function ran'); say('D1',abs(O['6 s'][1].get('first step back',0)-6)<.3 and abs(O['0.72 s'][1].get('first step back',0)-.72)<.3,'the number counts 8 ms passes')
    T=lambda n:[z[4] for z in Y[n][0]]; say('D2',max(T('0.72 s'))-min(T('0.72 s'))<.1 and all(T(n)[3]-T(n)[2]>2.9 and Y[n][0][3][1][1]>-.01 for n in('60 s','300 s')),'with a hold of 60 s or more the fourth knock wipes the table and puts all 3 degrees back, on a ramp of about half a second (first expected, wrongly: a loss of IAM)'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
