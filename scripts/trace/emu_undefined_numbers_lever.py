#!/usr/bin/env python3
"""Row 443: every single number without a definition that the code reads (docs/constants), raised by a tenth and lowered by a tenth, flags flipped, one at a time, in the running whole program of 20.19e.  Which move timing, fuel, throttle, boost or cam within a quarter of a second?
States as in emu_undefined_tables_lever.py: emu_undefined_numbers_lever.py [drive | idle], default both, a quarter of a second each.  A limit that is further than a tenth away does not show.  Nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','mapping')]
import emu_undefined_tables_lever as L,emu_editor_limits as M,constant_uses as C
def rows(p): return C.rows(*p[2:5])
def change(rom,a,kind,f):
    if kind=='f32':
        v=struct.unpack_from('>f',rom,a)[0]
        return None if not abs(v)<1e9 else [(a,struct.pack('>f',v*f if v else f-1))]
    n={'u8':1,'u16':2,'u32':4}[kind]; v=int.from_bytes(rom[a:a+n],'big')
    w=1-v if v<2 and n==1 else max(0,min((1<<8*n)-1,round(v*f) if round(v*f)!=v else v+(1 if f>1 else -1)))
    return [(a,w.to_bytes(n,'big'))]
if __name__=='__main__':
    rom=M.ROMS['20.19e']; R={}
    with Pool(6) as p:
        for l in p.map(rows,C.PAGES,1):
            for a,k,s,v,t in l: R.setdefault(a,(k,t))
    J={}
    for a,(k,_) in R.items():
        for f in(1.1,.9):
            ch=change(rom,a,k,f)
            if ch: J[a,f]=L.poke(ch)
    print(len(R),'numbers,',len(J),'changes'); w=sys.argv[1:]; L.PT[:]=[p for p in L.points() if not w or ('idle' in p[0])==(w[0]=='idle')]; h=L.hits(J,250,16); A=sorted({a for a,_ in h}); print(len(A),'numbers move an output within a quarter of a second')
    for a in A:
        k,t=R[a]; print('  0x%06X %s %s | %s'%(a,k,C.value(a,{'f32':'f','u8':'1','u16':'2','u32':'4'}[k],rom),'; '.join('%s in 0x%06X'%x for x in t[:1])[:190]))
        for f in(1.1,.9):
            if (a,f) in h: print('       %s %s'%('up  ' if f>1 else 'down',L.text(h[a,f])))
