#!/usr/bin/env python3
"""Row 349: the program's own small-pulse factor (record 0x0AC760, gate 0x0CC400, axis 0x0CD058) with the 1000 cc/min worksheet of item 518: where does it act, and can it reach the idle pulse?
Whole program, closed-loop engine model of item 474 with a straight-line injector.  Copies in memory only."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum,whole_car as W,emu_injector_swap_whole_program as SW
from emu_fuel_learning_maf import Fuel
def rom(k):
    if k=='today': return M.ROMS['20.19e']
    r=bytearray(SW.swap('f124')); o=M.ROMS['20.19e']
    f={'worksheet':None,'gate and axis as today':1.,'gate and axis x 2':2.}[k]
    if f:
        for a in [0xCC400]+[0xCD058+4*i for i in range(8)]: struct.pack_into('>f',r,a,struct.unpack_from('>f',o,a)[0]*f)
    return bytes(rom_checksum.fix(r))
KIND=('today','worksheet','gate and axis as today','gate and axis x 2')
for k in KIND: M.ROMS['sp '+k]=rom(k)
W.M.ROMS.update(M.ROMS)
STEPS=(('idle 850',850,.27,12000),('light 1600',1600,.2,6000),('coast 1900',1900,.15,4000),('cruise 2400',2400,.45,6000))
def one(k):
    c=Fuel('sp '+k,2000,.3,flex=1. if k=='today' else SW.K); c.run(12000); o=[]
    for n,rpm,load,ms in STEPS: c.go(rpm,load); c.run(ms); a,b=c.trims(); p=c.f(0x7D94)/1000; o.append((n,p,p/(1+(a+b)/100)/(1/1 if k=='today' else SW.K),a+b,c.f(0x7344)/1000))
    return k,o,dict(c.e.bad)
if __name__=='__main__':
    o=M.ROMS['20.19e']; print('gate %.0f us; axis'%struct.unpack_from('>f',o,0xCC400),struct.unpack_from('>8f',o,0xCD058))
    with Pool(4) as p: Z={k:(x,b) for k,x,b in p.map(one,KIND,1)}
    print('state: pulse ms | pulse without trims as ms of today\'s injector | AFC + AFL % | base pulse [7344] ms')
    for k in KIND: print('  ',k,*['| %s: %.3f %.3f %+.1f %.3f'%x for x in Z[k][0]],Z[k][1] or '')
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    v=lambda k,i,j:Z[k][0][i][j]
    say('P0',not any(b for _,b in Z.values()),'every function ran')
    say('P1',all(abs(v('worksheet',i,2)/v('today',i,2)-1)<.005 for i in range(4)),'worksheet: same fuel as today; pulses at idle %.2f ms, light load %.2f, coasting %.2f'%tuple(v('worksheet',i,1) for i in(0,1,2)))
    a=[100*(v('gate and axis as today',i,2)/v('worksheet',i,2)-1) for i in range(4)]; say('P2',a[0]<.1 and a[1]<1 and 3<a[2]<9 and abs(a[3])<.1,'with gate and axis left at today\'s numbers the factor acts only while coasting: %s %% more fuel'%['%.1f'%x for x in a])
    a=[100*(v('gate and axis x 2',i,2)/v('worksheet',i,2)-1) for i in range(4)]; say('P3',a[0]>8 and a[1]>20 and abs(a[3])<.1,'with both doubled it reaches idle and light load and leaves cruise alone: %s %% more fuel'%['%.1f'%x for x in a])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
