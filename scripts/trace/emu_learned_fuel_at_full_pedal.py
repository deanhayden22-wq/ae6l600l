#!/usr/bin/env python3
"""Row 351: what a value learned at 43 g/s in closed loop does to full pedal, with the upper limit of "A/F Learning #1 Airflow Ranges" at 40 g/s (20.19e), 50 (stock) and 60.
Whole program with the engine model of item 474.  The airflow reading is 4 % too high up to 60 g/s and right above, as the logs say (learned_fuel_at_full_pedal.py)."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum,whole_car as W
from emu_fuel_learning_maf import Fuel
ADDR=0xCC074
def rom(top):
    r=bytearray(M.ROMS['20.19e']); struct.pack_into('>f',r,ADDR+8,top); return bytes(rom_checksum.fix(r))
TOP=(40.,50.,60.)
for t in TOP: M.ROMS['top %.0f'%t]=rom(t)
W.M.ROMS.update(M.ROMS)
def one(k):
    top,secs,gs=k; L=gs*60/3300/1.04; c=Fuel('top %.0f'%top,3300,L,1.).warm(); c.err=1.04; c.go(3300,L); c.run(secs*1000); a,b=c.trims(); cells=c.learned()
    c.err=1.; c.go(2400,.45); c.run(1500); c.go(5000,2.4); c.run(3000); return k,a,b,cells,100*c.f(0x7878),c.lam*c.f(0x7310),c.f(0x7D94)/1000,dict(c.e.bad)
if __name__=='__main__':
    r=M.ROMS['20.19e']; print('limits g/s, 20.19e',struct.unpack_from('>3f',r,ADDR),'stock',struct.unpack_from('>3f',M.ROMS['stock'],ADDR))
    with Pool(9) as p: Z=p.map(one,[(t,s,g) for g in(43.,) for t in TOP for s in(0,15,40,120)],1)
    print('upper limit, seconds at the steady point, its g/s | AFC, AFL there % | the four cells % | full pedal at 200 g/s: AFL applied %, lambda over the one asked for, pulse ms')
    for z in Z: print('  ',*z[0],'| %+.1f %+.1f |'%z[1:3],*z[3],'| %+.1f %.3f %.2f'%z[4:7],z[7] or '')
    R={z[0][:2]:z for z in Z}; ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    lean=lambda t,s:100*(R[t,s][5]/R[t,0][5]-1)
    say('A0',not any(z[7] for z in Z),'every function ran')
    say('A1',-4.6<R[40.,120][2]<-2.5 and R[40.,120][3][3]<-2.5 and R[40.,120][3][2]==0,'two minutes at 43 g/s: %.1f %% learned, in the cell over the limit of 40'%R[40.,120][3][3])
    say('A2',lean(40.,120)>2.5,'full pedal then runs %.1f %% leaner (after 40 s %.1f %%)'%(lean(40.,120),lean(40.,40)))
    say('A3',all(abs(lean(t,120))<.3 and R[t,120][3][3]==0 and R[t,120][3][2]<-2.5 for t in(50.,60.)),'limit at 50 or 60: the same is learned in the cell below, and full pedal stays as it was (%.1f, %.1f %%)'%(lean(50.,120),lean(60.,120)))
    say('A4',all(abs(R[t,120][1]-R[40.,120][1])<.5 and abs(R[t,120][2]-R[40.,120][2])<.5 for t in(50.,60.)),'at the steady point itself nothing changes')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
