#!/usr/bin/env python3
"""Row 452: the table 0x0ACD90 is 0 at every coolant temperature except 0 C, where it is 2.75.  What does that do to the first 12 s of a start at -5, 0, 5 and 10 C?  The whole program is started (1.2 s of cranking first, emu_real_start.py) with the table as it is and with the 0 C cell at 0
(stored ROM sums corrected); fuel is the sum of all pulses.  Then one self-test table of item 644 is changed during a start, for the codes.  Nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import desc_types as T,emu_editor_limits as M,emu_real_start as RS,emu_undefined_tables_lever as L
ROM=M.ROMS['20.19e']; CELL=0xCDD70+8
def one(j):
    temp,ch=j; c=RS.Start(start=temp)
    if ch: L.poke(ch)(c)
    k0=[0.,0]
    def turn(cc,x): k0[0]+=cc.f(0x7D94); k0[1]+=1
    c.run(1200,turn); t0=c.t; s=[[0.,0.,0] for _ in range(4)]; m=[c.f(0x7400)]
    def each(cc,x):
        k=min(3,int((x-t0)//1000)//3); s[k][0]+=cc.f(0x7D94); s[k][2]+=1; m[0]=max(m[0],cc.f(0x7400))
    c.run(12000,each); return temp,bool(ch),[round(k0[0]/k0[1])]+[round(a/max(n,1)) for a,_,n in s],round(m[0],2),sorted({x[1] if isinstance(x,(list,tuple)) else x for _,x in c.said(0)})
if __name__=='__main__':
    v=T.read_table(ROM,0xACD90)['values']; print('0x0ACD90',v,'| stock the same:',T.read_table(M.ROMS['stock'],0xACD90)['values']==v)
    z=[(CELL,struct.pack('>H',0))]; J=[(float(t),ch) for t in(-5,0,5,10) for ch in(None,z)]+[(20.,None),(20.,L.raised(ROM,0xAB6C4))]
    with Pool(9) as p: R=p.map(one,J,1)
    print('start C | changed | mean pulse us while cranking (1.2 s), then in seconds 0-3, 3-6, 6-9, 9-12 | largest [7400] | codes')
    for r in R: print('  %5.0f | %-5s | %s | %.2f | %s'%r)
