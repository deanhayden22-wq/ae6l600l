#!/usr/bin/env python3
"""Row 333: an upshift and a plain lift in the whole program with "Overrun Fuel Cut Delay" as in 20.19e and with larger counts in copies in memory.
Upshift: pedal to 0, engine speed falls to the next gear's, neutral switch on for 0.2 s in the middle, pedal back.  Lift: pedal at 0 for 4 s in gear.  Nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum,whole_car as W
from emu_cold_engine_pull import st
KMH={1:8.5,2:14.8,3:19.6,4:26.5,5:34.5}                                         # km/h per 1000 rpm
def rom(n):
    r=bytearray(M.ROMS['20.19e'])
    if n:
        for a in range(0xCBCA0,0xCBCC0,2): struct.pack_into('>H',r,a,n)
    return bytes(rom_checksum.fix(r))
def run(k):
    n,g,rpm,zero,up=k; kmh=KMH[g]*rpm/1000; c=W.Car('20.19e',st('20.19e',rpm,.9,2.0,kmh),gear=g,rom=rom(n),force={0x6354:90.,0x65C0:0})
    def hold(a,v,l): c.e.c.flen[a]=l; c.e.c.fval[a]=v; c.e.put(a,l,v)
    for a in(0x971C,0x9704): hold(a,0,1)
    hold(0x65C0,0,1); hold(0x6552,1,1); hold(0x36E8,0x01FE,2); hold(0x6810,g,1); hold(0x5FC0,g,1); c.drive(20000); t0=c.t; o=dict(first=None,full=None,end=None); ms=int(zero*1000); nxt=kmh/KMH[g+1]*1000 if up else rpm
    def f(cc,t):
        e=t-t0
        if e%8==0:
            r=rpm+(nxt-rpm)*min(1,e/600) if up else max(1500,rpm-250*e/1000)
            cc.state(st('20.19e',r,.18,.95,kmh) if e<ms else st('20.19e',r,.9,2.0,kmh))
            if up:
                if e==200: hold(0x65C0,1,1); hold(0x6810,0,1)
                if e==400: hold(0x65C0,0,1); hold(0x6810,g+1,1); hold(0x5FC0,g+1,1)
        x=c.b(0x7D81)&15
        if x and o['first'] is None: o['first']=e
        if x==15 and o['full'] is None: o['full']=e
        if x==0 and o['first'] is not None and o['end'] is None: o['end']=e
    c.state(st('20.19e',rpm,.18,.95,kmh)); c.drive(ms+600,f); return k,o,[c.u16(a) for a in(0x7C8C,0x7C8E,0x7C90)],dict(c.e.bad)
if __name__=='__main__':
    K=[(n,g,r,z,1) for n in(0,80,115,150) for g,r,z in((1,4000,1.08),(2,3800,.88),(3,3600,1.0),(2,5200,.88),(3,2700,1.0))]+[(n,g,r,4.,0) for n in(0,115,150) for g,r in((2,3800),(3,3600),(4,3200))]
    with Pool(8) as p: Z=p.map(run,K,1)
    G={k:o for k,o,*_ in Z}
    print('count (0 as it is), gear, rpm, pedal at 0 s, upshift | ms to the first injector off, to all four off, fuel back | base, rung words at the end')
    for k,o,w,_ in Z: print('  ',*k,'|',*o.values(),'|',*w)
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('L0',not any(x[-1] for x in Z),'every function ran')
    say('L1',all(o['first'] and abs(o['first']-8*k[0]-16)<=8 or (o['first'] is None and 1000*k[3]<8*k[0]+24) or k[0]==150 and o['first']==1216 for k,o in G.items() if k[0]),'the first injector stops count x 8 ms + 16 ms after the lift, in every gear')
    say('L2',all(o['first'] is not None for k,o in G.items() if k[4] and not k[0]) and all(o['first'] is None for k,o in G.items() if k[4] and k[0]==150),'as it is every one of the 5 upshifts gets a cut, with 150 none')
    say('L3',all(o['full'] and o['full']-o['first']>300 for k,o in G.items() if not k[4]),'a plain lift still gets the full cut, all four %s ms after the lift with 150'%[o['full'] for k,o in G.items() if not k[4] and k[0]==150])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
