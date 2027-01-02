#!/usr/bin/env python3
"""Row 288: idle in the whole program with a small engine model that turns air and spark into engine speed."""
import os,struct,sys
from collections import deque
from multiprocessing import Pool
sys.path[:0]=[os.path.dirname(os.path.abspath(__file__)),os.path.join(os.path.dirname(os.path.abspath(__file__)),'..')]
import whole_car as W
from emu_knock_whole_program import volts
bits=lambda v: struct.unpack('>I',struct.pack('>f',v))[0]
class Idle(W.Car):
    """Engine at a standstill.  Air through the plate 1.77 + 0.94 g/s per % (logs), manifold 6 l, cylinder fill from the logs' idle points, torque 190 Nm per g/rev times a spark factor,
    friction 45 Nm at 805 rpm, inertia 0.18 kgm2, 100 ms from air to torque.  start = coolant C at the start: runs from second 0 of a start at that temperature (item 485); without it the engine counts as long running.  A start begins with 1.2 s of cranking at 200 rpm inside __init__ (before batch 65 it did not, and the after-start fuel was missing)."""
    def __init__(s,name='20.19e',rpm=1100.,flags=None,leak=0.,start=None,crank=1200):
        s.name=name; s.map=300.; s.load=0.; s.maf=4.; s.q=deque([.3]*100); s.leak=leak; s.pedal=1.0
        super().__init__(name,dict(rpm=rpm,speed=0.,pedal=s.pedal_v(0),map=300.,maf=volts(name,4.)),gear=0,force=None if start is None else {a:start for a in(0x6354,0x6350,0x4144)}); s.true=float(rpm); s.hold(0x6354,4,bits(90. if start is None else start)); s.hold(0x65C0,1,1)
        if start is not None and crank:   # the ECU loads the after-start fuel [7354], [7374] only while [726C] = 1, which log_replay.NORMAL pins at 0 (emu_real_start.py)
            s.hold(0x726C,1,1)
            def turn(c,t): s.engine(); s.true=s.rpm=200.; s.e.set({0x6624:200.,0x679C:200.})
            s.drive(crank,turn); s.hold(0x726C,1,0)
        s.t0=s.t   # from here the engine runs by itself
    def pedal_v(s,x): return PED0+x
    def hold(s,a,n,v): s.e.c.flen[a]=n; s.e.c.fval[a]=v; s.e.put(a,n,v)
    def engine(s,x=0.):
        thr=max(0.,s.f(0x62DC))/.84; m=(1.77+.94*thr+s.leak)*(1. if s.map<400 else max(.05,1-((s.map-400)/345.)**2)**.5)
        g=max(.02,.28*s.map/255*(1+.41*(s.true-805)/1000)); cyl=g*s.true/60
        s.map+=111*(m-cyl)*.001; s.maf+=(m-s.maf)*.02; s.q.append(g); g0=s.q.popleft(); t=s.f(0x7E90)
        T=190*g0*max(0,1-.00045*(30-t)**2)*(0 if s.b(0x7D80)&15==15 else 1)-45-.02*(s.true-805)-s.load
        s.true=max(100.,s.true+T/.18*9.549*.001); s.rpm=s.true
        s.e.set({0x6624:s.true,0x679C:s.true}); s.good.update({W.MAP:s.pressure(s.map),W.MAF:W.V(volts(s.name,max(1.5,s.maf)))})
    def run(s,ms,each=None):
        def f(c,t):
            s.engine()
            if each: each(c,t)
        s.drive(ms,f); return s
    def now(s): return dict(t=s.t,rpm=round(s.true),target=round(s.f(0x895C)),maf=round(s.maf,2),map=round(s.map),timing=round(s.f(0x7E90),1),thr=round(s.f(0x62DC)/.84,2),plate=round(s.f(0x8798),2),air=round(s.f(0x87A0),2),fb=round(s.f(0x8998),2),learned=round(s.f(0x8A14),2),on=s.b(0x8910),state=s.b(0x8970),rel=s.b(0x85D7))
PED0=.95
def step(k):
    name,what,arg=k; c=Idle(name,900.); c.run(16000); a=c.now(); hold=None
    fz=what.endswith('no timing')
    if fz: c.hold(0x7F74,4,bits(c.f(0x7F74)))
    if what.startswith('load'): c.load=arg
    if what.startswith('A/C'): c.hold(0x5BE3,1,1); c.load=arg
    if what.startswith('leak'): c.leak=arg
    if what.startswith('blip'):
        c.good.update({W.PEDAL1:W.V(1.25),W.PEDAL2:W.V(1.25)})
        while c.true<3000 and c.t<22000: c.run(20)
        c.good.update({W.PEDAL1:W.V(.95),W.PEDAL2:W.V(.95)})
    t0=c.t; lo=[9999,0]; hi=[0,0]; tl=[]; back=[0]
    def each(cc,t):
        if c.true<lo[0]: lo[:]=[c.true,t-t0]
        if c.true>hi[0]: hi[:]=[c.true,t-t0]
        if abs(c.true-c.f(0x895C))>40: back[0]=t-t0
        if t-t0 in (100,300,600,1000,2000,5000): tl.append((t-t0,round(c.true),round(c.f(0x7E90),1),round(c.f(0x62DC)/.84,2)))
    c.run(14000,each); z=c.now()
    return k,(a['rpm'],a['timing'],a['thr'],a['maf'],a['map']),[round(x) for x in lo],[round(x) for x in hi],tl,(z['rpm'],z['target'],z['timing'],z['thr'],z['maf']),c.e.bad
if __name__=='__main__':
    E='20.19e'; ok=N=0
    J=[(E,'load',8.),(E,'load, no timing',8.),(E,'load',-8.),(E,'load',15.),(E,'load',22.),(E,'A/C',8.),(E,'A/C',0.),(E,'leak',1.),(E,'leak',2.5),(E,'blip',0.),('stock','load',8.),('stock','blip',0.)]
    def say(n,good,txt):
        global ok,N; N+=1; ok+=bool(good); print(n,'PASS' if good else 'FAIL',txt)
    with Pool(11) as p: R=dict((r[0],r[1:]) for r in p.imap(step,J))
    print('   step | before: rpm, timing, throttle %, MAF, MAP | lowest rpm, ms | highest rpm, ms | (ms, rpm, timing, throttle) | after 14 s: rpm, target, timing, throttle, MAF')
    for k,r in R.items(): print('  ',*k,'|',*r[0],'|',*r[1],'|',*r[2],'|',*[x for x in r[3]],'|',*r[4])
    b=R[E,'load',8.][0]; say('I1',abs(b[0]-805)<25 and abs(b[1]-11.5)<1.5 and abs(b[2]-2.)<.4 and abs(b[3]-3.75)<.3 and abs(b[4]-255)<12,f'rests at {b}; the logs of 20.19e: 805 rpm, 11.5 deg, 2.0 %, 3.75 g/s, 255 mmHg')
    a,n=R[E,'load',8.],R[E,'load, no timing',8.]; say('I2',n[1][0]<a[1][0]-50 and n[2][0]>a[2][0]+50,f'8 Nm more: lowest {a[1][0]} rpm with idle timing, {n[1][0]} and then up to {n[2][0]} without it')
    say('I3',a[3][0][2]-b[1]>2 and abs(a[3][0][3]-b[2])<.05 and max(x[2] for k in((E,'load',15.),(E,'load',22.)) for x in R[k][3])<16.8,'after 100 ms timing has moved and the plate has not; timing goes no higher than 16.6')
    c=R[E,'A/C',8.]; say('I4',c[1][0]>a[1][0]+30 and c[3][0][3]>b[2]+1,f'announced A/C: plate {b[2]} to {c[3][0][3]} % within 100 ms, lowest {c[1][0]} instead of {a[1][0]} rpm')
    say('I5',R[E,'leak',1.][4][0]<845 and R[E,'leak',2.5][4][0]>900,f"air leak of 1 g/s ends at {R[E,'leak',1.][4][0]} rpm, 2.5 g/s at {R[E,'leak',2.5][4][0]} with the plate at {R[E,'leak',2.5][4][3]} %")
    print('ALL PASS' if ok==N else 'NOT ALL',ok)
