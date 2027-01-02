#!/usr/bin/env python3
"""Row 524: the tables without a definition that hold only zeros, each filled with one small and one larger value in the running program of 20.19e; which output moves?  Method of row 442 (emu_undefined_tables_lever.py), same four states, 1 s.
Small / larger: float 0.1 / 5; whole numbers 5 % / 25 % of their range above the zero, and 5 % below it where the cell can be negative.  Then again in a pedal press followed by a lift, warm and at 20 C, and in the first 15 s of a start at 20 C.   zero_tables_filled.py"""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','mapping')]
import emu_undefined_tables_lever as U
T=U.T
def filled(rom,a,share):
    t=T.read_table(rom,a); f,w=U.FMT[t['typecode']]; n=len([x for r in t['values'] for x in (r if isinstance(r,list) else [r])]); dp=struct.unpack_from('>I',rom,a+(12 if t['dim']=='2D' else 8))[0]
    tc=t['typecode']; z=round(-(t['bias'] or 0.)/t['scale']) if tc and t['scale'] else 0
    v={.05:.1,.25:5.,-.05:-.1}[share] if tc==0 else max(U.LIM[tc][0],min(U.LIM[tc][1],z+round(U.LIM[tc][1]*share))); return [(dp+i*w,struct.pack(f,v)) for i in range(n)],t,v
def moves():
    for n,ect in(('press and lift 85 C',85.),('press and lift 20 C',20.)):
        c=U.K.Knock('20.19e',2800,.6)
        for a in(0x6350,0x4144): c.hold(a,4,U.D.bits(ect))
        c.hold(0x6354,4,U.D.bits(20. if ect<50 else 45.)); c.drive(6000); st=lambda ped,mp,g:dict(rpm=2800.,speed=80.,pedal=ped,map=mp,maf=U.K.volts('20.19e',g))
        def step(c,ms,each,st=st):
            for k in range(6): c.state(st(3.2,500+k*120,28+k*10)); c.drive(50,each)
            c.drive(400,each)
            c.state(st(1.,220.,7.)); c.drive(1300,each)
        yield n,c,step
    import emu_real_start as E
    c=E.Start(start=20.); c.run(1500); yield 'start at 20 C',c,lambda c,ms,each:c.run(6000,each)
if __name__=='__main__':
    rom=U.M.ROMS['20.19e']; Z=[a for a in U.undefined() if U.raised(rom,a) is None]; J={}
    for a in Z:
        for s in(.05,.25,-.05):
            t=T.read_table(rom,a)
            if s<0 and t['typecode'] in(4,8) and not t['bias']: continue      # cannot hold less than 0
            try: J['%06X %g'%(a,s)]=U.poke(filled(rom,a,s)[0])
            except Exception as x: print('not tried %06X'%a,x)
    print(len(Z),'tables of zeros,',len(J),'tries'); U.PT[:]=list(U.points())+list(moves()); h=U.hits(J,ms=1000,group=4)
    import json; F=json.load(open(os.path.join(H,'..','..','disassembly/maps/function_census.json')))['functions']
    print(len({k[:6] for k in h}),'tables move an output')
    for k in sorted(h): print(k,'|',filled(rom,int(k[:6],16),float(k[7:]))[2],'|',U.text(h[k]))
