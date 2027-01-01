#!/usr/bin/env python3
"""Row 413: 20.19f (item 580) with only its cam part and only its timing part, against both together: does one part reach into the other's zone, so that the score cannot tell them apart?  A grid over the two zones of score_log.py in the whole program.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,rom_checksum,check_tune
W=F.W; M=F.M; E=F.E; BY=F.BY
def part(tabs):
    r=bytearray(E)
    for a in tabs: n=BY[a].byte_length; r[a:a+n]=F.F[a:a+n]
    return bytes(rom_checksum.fix(r))
M.ROMS['cam only']=part(F.CAM); M.ROMS['timing only']=part(F.BASE); N=('20.19e','cam only','timing only','20.19f staged')
Z={'highway':[(r,l) for r in(3100,3350,3600) for l in(.9,1.,1.15)],'pull-away':[(r,l) for r in(1600,1900,2200,2400) for l in(1.,1.15,1.3)],'between':[(2600,1.),(2600,1.2),(2800,1.)]}
def pt(k):
    n,(r,l)=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=2.2,map=400+l*330,maf=F.volts('20.19e',l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:15.,0x971C:0,0x9704:0}); c.drive(9000); return k,c.f(0x7E90),c.f(0x9244),14.7/c.f(0x7310),c.f(0x7D94),dict(c.e.bad)
if __name__=='__main__':
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(pt,[(n,s) for n in N for v in Z.values() for s in v],3)}
    d=lambda n,s,i:R[n,s][i]-R['20.19e',s][i]; print('less 20.19e, timing | cam, for cam only / timing only / both')
    for z,v in Z.items():
        for s in v: print('   %-9s %d %.2f |'%(z,*s),' / '.join('%+.2f'%d(n,s,0) for n in N[1:]),'|',' / '.join('%+.1f'%d(n,s,1) for n in N[1:]))
    for n in N[1:3]: print(n,'check_tune, beyond 20.19e:',sorted({k for _,k,_ in check_tune.check(M.ROMS[n],E)}-{k for _,k,_ in check_tune.check(E,E)}) or 'nothing')
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    A=[s for v in Z.values() for s in v]; say('H0',not any(r[-1] for r in R.values()),'every function ran')
    say('H1',all(abs(d('cam only',s,0))<.02 and abs(d('cam only',s,1))<.05 for s in Z['highway']),'the cam part changes nothing in the highway zone'); say('H2',all(abs(d('timing only',s,0))<.02 and abs(d('timing only',s,1))<.05 for s in Z['pull-away']),'the timing part changes nothing in the pull-away zone')
    say('H3',all(abs(d('20.19f staged',s,i)-d('cam only',s,i)-d('timing only',s,i))<.03 for s in A for i in(0,1)) and all(abs(d(n,s,2))<.005 and abs(d(n,s,3))<1 for n in N[1:] for s in A),'both together = the sum of the two; mixture and fuel the same'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
