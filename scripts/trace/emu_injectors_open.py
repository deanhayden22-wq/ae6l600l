#!/usr/bin/env python3
"""Row 306: injector pulses near and over one engine cycle: the pulse placing code with a timer that really counts, over 12 cycles; and what the whole program asks for at 5000 to 6500 rpm."""
import os,sys,io,contextlib
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_cold_engine_pull import st
import emu_requested_torque as T
from emu_torque_self_tests import A,C
F440,F444,F640,F666,F66C=0xFFFFF440,0xFFFFF444,0xFFFFF640,0xFFFFF666,0xFFFFF66C
class Timer:
    """One injector channel.  Free counter 4 us; at the compare count the down counter starts; writing 1 to F666 starts it at once; at 0 the output closes and the interrupt 0x00A1A6 comes if it is allowed."""
    def __init__(s,rpm,dead):
        e=s.e=T.machine(C); plain=e.write; s.M={a:0 for a in(*range(F440,F440+12,2),*range(F640,F640+8,2),F666,0xFFFFF66A,F66C)}
        for a in s.M: e.mmio(a,0)
        def write(a,n,v):
            if a in s.M:
                s.M[a]=v&0xFFFF; e.mmio(a,v&0xFFFF)
                if a==F640: s.left=v&0xFFFF
                if a==F666 and v&1 and s.left: s.on=True
                if a==0xFFFFF66A and False: pass
            else: plain(a,n,v)
        e.write=write; s.left=0; s.on=False; s.irq=False; s.cnt=1000; s.deg=0.; s.dpc=rpm*6*4e-6; s.rpm=rpm; s.open=0
        for a in range(0x4280,0x4300,4): e.write(A(a),4,0)
        for f in(0xBE81C,0xBE82C,0x317C,0x3190): e.stub(f,r0=0)
        e.stub(0xE6E4,fn=lambda m:setattr(s,'irq',bool(m.R[6])) if m.R[5]&1 else None)
        e.write(A(0x4280),4,int(dead*4)); half=int(30/rpm*4e6); e.write(A(0x4158),4,half); e.write(A(0x4154),4,half//6)
    def sync(s):
        e=s.e; e.write(A(0x416C),4,s.cnt<<4&0xFFFFFFFF); e.write(A(0x4168),4,T.f2b(float(s.deg%720))); e.mmio(F440,s.cnt&0xFFFF); e.mmio(F640,s.left); e.mmio(F666,int(s.on))
    def call(s,f,r4=0,r5=0,fr4=0.): s.sync(); s.e.steps=0; s.e.call(f,regs={4:r4,5:r5,6:0},fregs={4:fr4})
    def b(s,o): return s.e.read(A(0x4284+o),1)
    def tick(s):
        if not s.on and s.left and s.cnt&0xFFFF==s.e.read(F444,2): s.on=True
        s.cnt+=1; s.deg+=s.dpc
        if s.on:
            s.open+=1; s.left-=1
            if s.left<=0:
                s.on=False; s.left=0
                if s.irq: s.call(0xA1A6,0)
def cycles(k):
    """(rpm, pulse us, dead us, end angle after the placing): % of time open and fuel per cycle us, middle of 12 cycles"""
    rpm,us,dead,lead=k; t=Timer(rpm,dead); n=int(720/t.dpc); per=30/t.dpc; O=[]; nx=0; skip=0
    for c in range(12):
        t.open=0
        for j in range(n):
            if j==0:
                if t.b(23): skip+=1
                else: t.call(0x9B2C,0,int(us*4),(t.deg+lead)%720)
            if t.cnt-1000>=nx*per: t.call(0x9A14); nx+=1
            t.tick()
        O.append(t.open/n)
    # after the last cycle nothing new is placed: how long does it stay open?
    t.open=0; still=0
    for j in range(2*n):
        if t.cnt-1000>=nx*per: t.call(0x9A14); nx+=1
        t.tick()
    return k,round(100*sum(O[4:])/8,1),round(100*(us+dead)/(1.2e8/rpm),1),skip,round(t.open*4/1000,2)
def ask(k):
    n,rpm=k; load=1.8; s=lambda l:st(n,rpm,l,4.4,rpm/50); c=W.Car(n,s(load),gear=3,force={0x6354:90.,0x971C:0,0x9704:0}); [c.e.put(a,1,0) for a in(0x971C,0x9704)]; c.drive(45000); t0=c.t; o={}
    for load in(2.2,2.4,2.6,2.8,3.0,3.2,3.4,3.6): c.state(s(load)); c.drive(900); o[load]=(round(c.f(0x63F8),2),round(100*(c.f(0x7D94)+int.from_bytes(bytes(c.b(0x4280+i) for i in range(4)),'big')/4)/(1.2e8/rpm)),round(100*c.f(0x7D94)/(1.2e8/rpm)))
    e=dict(o); return k,e,[q for t,q in c.said(t0)],c.b(0x7D80)&15,round(c.f(0x5CA4)/51.715,1),dict(c.e.bad)
LOADS=(2.2,2.4,2.6,2.8,3.,3.2,3.4,3.6)
def job(j): return j[0](j[1])
if __name__=='__main__':
    KC=[(r,us,800,700) for r in(5000,6000,6500) for us in(3000,.80,.95,1.,1.04,1.2)]; KC=[(r,us if us>2 else int(us*1.2e8/r-800),d,l) for r,us,d,l in KC]+[(6000,20000,800,l) for l in(340,600)]; KA=[(n,r) for n in('20.19e','20.19c') for r in(4500.,5000.,5500.,6000.,6500.)]
    with Pool(9) as p: Z=p.map(job,[(ask,k) for k in KA]+[(cycles,k) for k in KC],1)
    a=Z[:len(KA)]; c=Z[len(KA):]
    print('pulse placing code with a counting timer: rpm, pulse us, dead time us, wanted end (degrees after placing) | % of the time open, % asked for, pulses not placed, ms still open after the last cycle')
    for z in c: print('  ',*z[0],'|',*z[1:])
    print('whole program at full pedal: % of the cycle asked for with dead time, by load',*LOADS)
    for z in a: print('  ',*z[0],'|',*[v[1] for v in z[1].values()],'| codes',z[2],'injectors cut',z[3],'boost target',z[4])
    ok=[]
    def say(n,c_,t): ok.append(bool(c_)); print(n,'PASS' if c_ else 'FAIL',t)
    say('O0',not any(z[5] for z in a),'every function ran')
    say('O1',all(abs(z[1]-z[2])<.6 and z[4]==0 for z in c if z[2]<=100),'up to 100 % the injector is open exactly as long as asked')
    say('O2',all(abs(z[1]-100)<.2 and z[4]<(z[2]-100)*1.2e3/z[0][0]+.1 for z in c if z[2]>100),'over 100 % it stays open all the time; the excess is not saved up: the last pulse closes at its own end')
    say('O3',all(z[2]==[] and z[3]==0 for z in a if max(v[1] for v in z[1].values())>100) and any(max(v[1] for v in z[1].values())>110 for z in a),'the program asks for up to '+str(max(v[1] for z in a for v in z[1].values()))+' % without a code or a cut')
    say('O4',len({z[4] for z in a if z[0]==('20.19e',5500.)})==1 and all(abs(x[1][l][1]-y[1][l][1])<=1 for x in a for y in a if x[0][1]==y[0][1] for l in LOADS),'20.19c and 20.19e ask for the same at the same load')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
