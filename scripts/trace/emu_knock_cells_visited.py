#!/usr/bin/env python3
"""Row 313: the cell picker of the learned knock table (0x0461D2) against the copy of it in learned_knock_cells_in_logs.py, and how wide one cell is at full pedal.  A few seconds."""
import os,random,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_torque_self_tests import A,T,mk
import learned_knock_cells_in_logs as K
def walk(n,steps=4000):
    """random walk over rpm and load through the ROM routine and through band(); number of differences"""
    R,X,hr,hl=K.cal(n); e=mk(bytes(K.M.ROMS[n])); rnd=random.Random(1); r,l=2000.,.6; br=bl=None; bad=0; hit=set()
    for i in range(steps):
        r=min(7000.,max(700.,r+rnd.choice((-900,-120,-40,-15,15,40,120,900))*rnd.random())); l=min(3.6,max(.1,l+rnd.choice((-.6,-.08,-.02,.02,.08,.6))*rnd.random()))
        e.write(A(0x6624),4,T.f2b(r)); e.write(A(0x63F8),4,T.f2b(l)); e.steps=0
        e.call(0x0461D2); br=K.band(R,hr,r,br if i else 0); bl=K.band(X,hl,l,bl if i else 0); rom=(e.read(A(0x82A8),1),e.read(A(0x82A9),1),e.read(A(0x8298),1)); bad+=rom!=(br,bl,br*5+bl); hit.add(rom)
    return bad,len(hit)
if __name__=='__main__':
    ok=[]
    def say(n,c,x): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',x)
    N=('stock','20.19c','20.19e'); W={n:walk(n) for n in N}
    for n in N: R,X,hr,hl=K.cal(n); print('  ',n,'rpm limits',[round(x) for x in R],'load limits',[round(x,2) for x in X],'hysteresis %.0f rpm, %.2f load'%(hr,hl))
    say('V1',all(b==0 for b,_ in W.values()),'cell picked by the ROM = cell picked by the log script in 4000 steps each; differences and cells hit: '+str(W))
    say('V2',all(K.band(K.cal(n)[0],50,r,None)==6 for n in N[1:] for r in(4700.,5500.,6600.)) and K.band(K.cal('stock')[0],50,5500.,None)!=K.band(K.cal('stock')[0],50,5700.,None),'everything over 4600 rpm is one rpm band in 20.19c and 20.19e; stock splits again at 5600')
    top={n:round(K.cal(n)[1][3],2) for n in N}; say('V3',top['20.19c']<2.05<top['20.19e'],'the highest load limit is %s: full pedal (load 2.3 to 3.5) is always in the last column of 20.19c'%top)
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
