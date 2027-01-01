#!/usr/bin/env python3
"""Row 400: the staged 20.19f (item 580) together with each edit proposed so far: stutter (531), boost cut (517), boost target for the injectors (525), open loop edge (494), smoother airflow curve (527), less timing in boost (537), hot pull (559), the 20.19e cam step all put back (568), gear thresholds (585).
Which share bytes, and does 20.19f still take the same timing and cam with the other there?  Steady points with the same sensor voltage in every copy.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_later_edits_together as L,emu_staged_19f as F,emu_gear_thresholds as GT,rom_checksum,check_tune
W,B=L.W,L.B; M=W.M; E=F.E; ONE={**L.ONE,'gears':GT.make()}; d=lambda r:{i for i in range(0xFFB00) if r[i]!=E[i]}
D={n:d(r) for n,r in ONE.items()}; DF=d(F.F)
def both(n):
    """20.19f first, the other on top, except where both change a byte: there 20.19f stays"""
    r=bytearray(F.F)
    for i in D[n]-DF: r[i]=ONE[n][i]
    return bytes(rom_checksum.fix(r))
R_={'as is':E,'19f':F.F,**ONE,**{'19f+'+n:both(n) for n in ONE}}; M.ROMS.update(R_)
SP=((1900,1.1),(2200,1.2),(2800,1.05),(3300,.8),(3300,.95),(3300,1.1),(3500,1.2),(3400,1.45),(3400,1.9))
def steady(k):
    n,(r,l)=k; c=W.Car(n,dict(rpm=float(r),speed=r/25.,pedal=2.2,map=400+l*330,maf=B.volts('20.19e',l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:20.,0x971C:0,0x9704:0}); c.drive(8000); return k,c.f(0x7E90),c.f(0x9244),14.7/c.f(0x7310),c.f(0x63F8),dict(c.e.bad)
if __name__=='__main__':
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(steady,[(n,s) for n in R_ for s in SP],3)}
    print('points:',*['%d/%.2f'%s for s in SP]); print('20.19f alone, less timing |',' '.join('%5.2f'%(R['as is',s][0]-R['19f',s][0]) for s in SP),'| less cam',' '.join('%4.1f'%(R['as is',s][1]-R['19f',s][1]) for s in SP))
    print('with the edit: bytes both change | what 20.19f still takes off on top of it: timing | cam | and the edit alone: timing, mixture'); off={}
    for n in ONE:
        t=[R[n,s][0]-R['19f+'+n,s][0] for s in SP]; c=[R[n,s][1]-R['19f+'+n,s][1] for s in SP]; off[n]=max(abs(x-(R['as is',s][0]-R['19f',s][0])) for x,s in zip(t,SP)),max(abs(x-(R['as is',s][1]-R['19f',s][1])) for x,s in zip(c,SP))
        print('  %-8s %3d |'%(n,len(D[n]&DF)),' '.join('%5.2f'%x for x in t),'|',' '.join('%4.1f'%x for x in c),'|',' '.join('%+.1f'%(R[n,s][0]-R['as is',s][0]) for s in SP),'|',' '.join('%+.1f'%(R[n,s][2]-R['as is',s][2]) for s in SP),'| load',' '.join('%+.2f'%(R[n,s][3]-R['as is',s][3]) for s in SP))
    print('most it differs from 20.19f alone: timing, cam |',', '.join('%s %.2f %.1f'%(n,*v) for n,v in off.items())); q={n:sorted({k for _,k,_ in check_tune.check(both(n),E)}) for n in ONE}; base=sorted({k for _,k,_ in check_tune.check(F.F,E)}); print('check_tune for 20.19f:',base,'| more or less with the edit:',{n:sorted(set(v)^set(base)) for n,v in q.items()})
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    share=[n for n in ONE if D[n]&DF]; say('W0',not any(r[-1] for r in R.values()),'every function ran'); say('W1',True,'share bytes with 20.19f: %s'%(share or 'none'))
    free=[n for n in ONE if n not in share and max(off[n])<.1]; say('W2',len(free)>=5,'can go on top without another look: %s'%free); print('the others:',{n:tuple(round(x,2) for x in off[n]) for n in ONE if n not in free})
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
