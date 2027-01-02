#!/usr/bin/env python3
"""Row 547: what P219A (one cylinder leaner or richer) needs, and whether it can come in the tune.
Verdict routine 0x07DC88 run at the end of its driving window (2000 passes) and its standing window (900 passes) with chosen learned fuel, peak counts and slow rear trim centre [318C].   one_cylinder_code.py"""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_torque_self_tests import A,C,mk,call
import emu_requested_torque as T, emu_editor_limits as M
F=T.f2b
def verdict(rom,afl,lean=0,rich=0,g=0.,drive=1):
    """codes reported: 'set' / 'pass' / none"""
    e=mk(rom); o=[]
    e.stub(0x9ED90,fn=lambda m:o.append('set') or 0); e.stub(0x9EDEC,fn=lambda m:o.append('pass') or 0)
    for a in(0x316C,0x3174,0x317C,0x3184): e.write(A(a),4,F(0.))
    e.write(A(0x317C),4,F(afl)); e.write(A(0x318C),4,F(g)); e.write(A(0xA290),1,1)
    e.write(A(0xA26C),2,0 if drive else 900); e.write(A(0xA26E),2,2000 if drive else 0)
    for b,n in((0xA278 if drive else 0xA270,rich),(0xA288 if drive else 0xA280,lean)):
        for k in range(4): e.write(A(b+2*k),2,n if k==0 else 0)
    e.write(A(0xA292),1,1); e.write(A(0xA293),1,1); call(e,0x7DC88); return o[0] if o else 'none'
if __name__=='__main__':
    ok=True
    for v in('20.19e','stock') if 'stock' in M.ROMS else ('20.19e',):
        r=M.ROMS[v]; print(v,'limits: learned fuel under %.3f or over %.3f; rear trim centre under %.4f or under %.4f'%struct.unpack('>4f',r[0xC5088:0xC5098]),'| clamp of the centre: %g .. %g'%(struct.unpack('>f',r[0x36000:0x36004])[0],struct.unpack('>f',r[0x35FFC:0x36000])[0]))
        for w in(1,0):
            for n,k in(('one lean cylinder',dict(afl=.10,lean=400)),('one rich cylinder',dict(afl=-.20,rich=400))): print('  %s, %s: centre 0: %s; -0.001: %s; -0.013: %s'%('driving' if w else 'standing',n,*[verdict(r,g=g,drive=w,**k) for g in(0.,-.001,-.013)]))
    r=M.ROMS['20.19e']; print('lean cylinder, driving, centre -0.013: learned +7 %%: %s, +8 %%: %s; peaks 127: %s, 128: %s'%(verdict(r,.07,400,g=-.013),verdict(r,.08,400,g=-.013),verdict(r,.1,127,g=-.013),verdict(r,.1,128,g=-.013)))
    c=all(verdict(r,a,l,q,0.,w)!='set' for a in(.1,.25,-.2,-.25) for l in(0,400,2000) for q in(0,400,2000) for w in(0,1)); ok&=c; print('PASS' if c else 'FAIL','20.19e: with the centre at 0 no combination of learned fuel and peaks sets the code'); sys.exit(not ok)
