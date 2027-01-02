#!/usr/bin/env python3
"""Row 499: every trouble code, set as stored and as failing now (status arrays [AD52 + slot] and [3836 + 2 slot], item 138), one at a time in the whole program of 20.19e.  What changes at the engine?
Idle, light cruise, 3000 rpm in boost and a full-pedal point, 3 s each, after 45 s of warm-up.  Records from 0x09A834 (20 bytes: +2 slot, +3 mask, +4 code), switch bytes 0x09A770.   every_stored_code.py [workers]"""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M,change_and_compare as D
N=(0x9B770-0x9A834)//20+1
def records(rom): return {k:(int.from_bytes(rom[a+4:a+6],'big'),rom[a+2],rom[a+3],ON[k]) for k in range(N) for a in (0x9A834+20*k,) if rom[a+3]}
def name(c): return 'PCBU'[c>>14]+'%04X'%(c&0x3FFF)
ON={}
def put(c,a,n,v): c.e.put(a,n,v); c.e.c.flen[a]=n; c.e.c.fval[a]=v
def car(n,st,g):
    rom=bytearray(M.K.W.M.ROMS['20.19e'] if hasattr(M.K,'W') else M.W.M.ROMS['20.19e']); ON.update({k:rom[0x9A770+k] for k in range(N)}); rom[0x9A770:0x9A770+N]=bytes(N)      # no code comes by itself: the model car has no cams, network or heaters
    c=M.W.Car('20.19e',st,rom=bytes(rom),gear=g or 6,force={**M.WARM,0x653C:1.,0x6552:1}); c.drive(45000); return c      # front sensor hot and at lambda 1; 45 s for the after-start fuel to fade
def setter(slot,mask):
    def f(c):
        v=c.b(0xAD52+slot)|mask; put(c,0xAD52+slot,1,v); w=c.b(0x3836+2*slot)|mask; put(c,0x3836+2*slot,2,w<<8|w^255)      # the kept array holds value and complement in one word
    return f
def places():
    K=M.K
    yield 'idle',dict(rpm=800,speed=0,pedal=.9,map=250,maf=1.15),0
    yield 'light cruise 2600 / 0.5',K.state('20.19e',2600,.5),4
    yield 'boost 3000 / 1.5',K.state('20.19e',3000,1.5),4
    yield 'full pedal 4400 / 2.4',K.state('20.19e',4400,2.4),4
if __name__=='__main__':
    w=int(sys.argv[1]) if len(sys.argv)>1 else 4; D.OUT=M.bare+(('cut channels',0x7D80,0),) if 0 else M.bare; all_={}; R=None
    for n,st,g in places():
        c=car(n,st,g); print(n,'codes before:',c.said(),flush=True)
        R=R or records(c.rom); J={k:setter(s,m) for k,(cd,s,m,on) in R.items()}
        for k,d in D.compare(c,J,3000,workers=w,group=6).items(): all_.setdefault(k,{})[n]=d
        print(n,'done',flush=True)
    print('%d records, %d switched on in this file; %d change something'%(len(R),sum(r[3]!=0 for r in R.values()),len(all_)))
    G={}
    for k,d in all_.items(): G.setdefault(repr(d),[]).append(k)
    for t,ks in sorted(G.items(),key=lambda x:x[1][0]):
        print('\n'+', '.join('%s%s (%d)'%(name(R[k][0]),'' if R[k][3] else ' off',k) for k in ks))
        for p,d in all_[ks[0]].items(): print('   %-26s %s'%(p,', '.join('%s %s'%(a,v if isinstance(v,str) else '%+.2f'%v) for a,v in d.items())))
