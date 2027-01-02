#!/usr/bin/env python3
"""Row 450: which tables without a definition set P0606 (torque self-test) when changed?  Every one raised by a tenth of its largest value, steady at 2800 rpm / load 1.0, 3 s, stored ROM sums corrected.  Then each that stops the fuel is run alone for its code,
also lowered by a tenth.  Nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','mapping')]
import change_and_compare as D,desc_types as T,emu_editor_limits as M,emu_knock_whole_program as K,emu_undefined_tables_lever as L
from emu_plate_gate_and_timing import fork
ROM=M.ROMS['20.19e']
def warm(): c=K.Knock('20.19e',2800,1.); c.hold(0x6354,4,D.bits(90.)); c.drive(3000); return c
def lowered(a):
    """the mirror of raised(): every cell moved down by what raised() moves it up, kept inside the cell type"""
    t=T.read_table(ROM,a); f,w=L.FMT[t['typecode']]; o=[]
    for p,b in L.raised(ROM,a):
        v,=struct.unpack_from(f,ROM,p); n,=struct.unpack(f,b); x=2*v-n; o.append((p,struct.pack(f,x if t['typecode'] not in L.LIM else max(L.LIM[t['typecode']][0],min(L.LIM[t['typecode']][1],x)))))
    return o
def alone(a):
    c=warm(); r=[]
    for ch in(L.raised(ROM,a),lowered(a)):
        def f(c): L.poke(ch)(c); t=c.t; c.drive(3000); return [sorted({x[1] if isinstance(x,(list,tuple)) else x for _,x in c.said(t)}),round(c.f(0x7D94))]
        r.append(fork(c,f))
    return a,r
def in_pull(a):
    """the same change in the full pull of emu_undefined_levers_more.py, and how long the fuel is off"""
    import emu_undefined_levers_more as E
    _,c,go,ms=E.pull()[0]; L.poke(L.raised(ROM,a))(c); t=c.t; off=[]; go(c,ms,lambda cc,x:off.append(x-t) if cc.f(0x7D94)<1 else None)
    return a,sorted({x for _,x in c.said(t)}),(off[0],off[-1],len(off)) if off else None,c.b(0x973A)
if __name__=='__main__':
    J={a:L.poke(ch) for a in L.undefined() if (ch:=L.raised(ROM,a))}; h=D.compare(warm(),J,3000,group=16); cut=sorted(a for a,d in h.items() if d.get('pulse us',0)<-2000 or 'stopped' in d)
    print(len(J),'tables tried,',len(cut),'stop the fuel')
    with Pool(9) as p: R=dict(p.map(alone,cut,1))
    n=[]
    for a in cut:
        v=T.read_table(ROM,a)['values']; same=T.read_table(M.ROMS['stock'],a)['values']==v; u,d=R[a]; print('  0x%06X up: %s pulse %d | down: %s pulse %d | %s %s'%(a,u[0],u[1],d[0],d[1],'as stock' if same else 'CHANGED',str(v)[:90]))
        if 'P0606' in u[0]+d[0]: n.append(a)
    with Pool(3) as p:
        for a,co,off,m in p.map(in_pull,(0xAB6D0,0xAB6DC,0xAB724),1): print('  0x%06X in a full pull: %s, fuel off from and to ms, samples: %s, throttle motor off %d, %s %s'%(a,co,off,m,'as stock' if T.read_table(M.ROMS['stock'],a)['values']==T.read_table(ROM,a)['values'] else 'CHANGED',T.read_table(ROM,a)['values'])); n+=[a]*('P0606' in co)
    n.sort(); print(len(n),'set P0606:',' '.join('0x%06X'%a for a in n))
