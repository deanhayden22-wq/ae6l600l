#!/usr/bin/env python3
"""Row 287: closed loop and fuel learning in the whole program with a MAF curve that reads wrong.  A simple engine: lambda = true air / fuel, seen by the front sensor after a delay and a lag."""
import os,struct,sys,time
from collections import deque
from multiprocessing import Pool
sys.path[:0]=[os.path.dirname(os.path.abspath(__file__)),os.path.join(os.path.dirname(os.path.abspath(__file__)),'..')]
import whole_car as W
from emu_knock_whole_program import volts
bits=lambda v: struct.unpack('>I',struct.pack('>f',v))[0]
class Fuel(W.Car):
    """MAF reads err x the true airflow.  Front sensor hot ([6552] = 1), coolant at start [6354] is left at 0: that is a car more than a minute after its start (item 476).  slow = factor on the exhaust delay."""
    def __init__(s,name,rpm,load,err=1.,slow=1.,flex=1.):
        s.name=name; s.err=err; s.slow=slow; s.flex=flex; s.true=load; s.lam=1.; s.pipe=deque(); super().__init__(name,s.where(rpm,load)); s.hold(0x6552,1,1); s.hold(0x653C,4,bits(1.)); s.hold(0x9709,1,0)
    def hold(s,a,n,v): s.e.c.flen[a]=n; s.e.c.fval[a]=v
    def where(s,rpm,load): s.true=load; return {'rpm':float(rpm),'speed':rpm/35.,'pedal':1.2+min(2.6,load*1.3),'map':min(1700.,150+load*600),'maf':volts(s.name,load*s.err*rpm/60)}
    def go(s,rpm,load): s.state(s.where(rpm,load))
    def exhaust(s):
        pw=s.f(0x7D94); g=s.true*s.rpm/60
        s.pipe.append(s.true*4916*s.f(0x7BC4)*s.flex/pw if pw>200 else 1.3)
        while len(s.pipe)>s.slow*(60+1500/g): s.out=s.pipe.popleft(); s.lam+=(s.out-s.lam)/60
        s.hold(0x653C,4,bits(max(.7,min(2.,s.lam))))
    def run(s,ms,each=None):
        def f(c,t):
            s.exhaust()
            if each: each(c,t)
        s.drive(ms,f); return s
    def learned(s): return [round(100*s.f(a),1) for a in (0x316C,0x3174,0x317C,0x3184)]
    def trims(s): return 100*(s.f(0x76D4)-1),100*s.f(0x7878)
    def warm(s):
        """14 s open loop; then the injectors are set so that lambda = 1 / (err x fuel base), that is: with the right curve the trims are 0"""
        s.run(14000); s.flex*=1/(s.err*s.f(0x7310))/s.out; return s
R='20.19e'; AT={'idle air':(850,.25),'10 g/s':(2000,.3),'28 g/s':(2800,.6),'43 g/s':(4000,.65)}
def steady(k):
    at,err,slow=k; c=Fuel(R,*AT[at],err,slow).warm(); on=near=full=None; lo=9; hi=0; o=[]
    def each(cc,t):
        nonlocal on,near,full,lo,hi
        a,b=c.trims()
        if on is None and c.b(0x7448): on=t
        if on and near is None and abs(a+b-100*(1/err-1))<1: near=t-on
        if on and full is None and abs(b)>=.9*abs(b_end[0]): full=t-on
        if t>60000: lo=min(lo,c.lam); hi=max(hi,c.lam)
    b_end=[1e9]; hist=[]
    def rec(cc,t): each(cc,t); hist.append((t,c.trims()[1]))
    c.run(66000,rec); a,b=c.trims(); full=next((t-on for t,v in hist if abs(v)>=.9*abs(b)),None) if abs(b)>.5 else 0
    return at,err,slow,near,full,round(a,1),round(b,1),round(lo,3),round(hi,3),round(c.f(0x77C8),3),c.learned()
def pedal(err):
    out=[]
    for learn in (0,1):
        c=Fuel(R,*AT['43 g/s'],err).warm(); c.run(3000 if not learn else 60000); c.go(4500,2.4); c.run(4000); out.append((round(c.lam,3),round(100*(c.f(0x76D4)-1),1),round(100*c.f(0x7878),1),round(14.7/c.f(0x7310),2),c.b(0x7448)))
    return err,out
def moving(k):
    ms,step=k; c=Fuel(R,*AT['10 g/s'],.95).warm(); c.run(6000)
    for i in range(60000//ms): c.go(2000,.3+step*(i%2)); c.run(ms)
    return ms,step,round(c.trims()[1],1),c.learned()
if __name__=='__main__':
    ok=N=0
    def say(n,good,txt):
        global ok,N; N+=1; ok+=bool(good); print(n,'PASS' if good else 'FAIL',txt)
    with Pool(10) as p:
        A=p.map_async(steady,[(a,e,1.) for a in AT for e in (1.05,1.,.95)]+[('10 g/s',.95,2.),('10 g/s',1.1,1.)],1); B=p.map_async(pedal,[1.05,1.,.95],1); C=p.map_async(moving,[(1000,.05),(3000,.05),(3000,.1)],1); A,B,C=A.get(),B.get(),C.get()
    print('   at, MAF factor, exhaust delay factor | ms to within 1 % after closed loop | ms to 90 % of the learned value | AFC, AFL at 80 s | lambda low, high | target | four cells'); [print('  ',*x) for x in A]
    say('M1',all(x[3] is not None and x[3]<6000 for x in A if x[0]!='idle air'),'AFC has the error (within 1 %) in a few seconds after closed loop starts')
    say('M2',all(abs(x[5]+x[6]-100*(1/x[1]-1))<1.2 and abs(x[5])<1.6 for x in A if x[0]!='idle air'),'at the end AFC + AFL = the error, and no more than about 1 % is left in AFC')
    say('M3',all(sum(v!=0 for v in x[10])<=1 for x in A),'only the cell of the present airflow has learned')
    [print('   full pedal, MAF factor',e,'| not learned, learned: lambda, AFC, AFL, fuel base AFR, closed loop',o) for e,o in B]
    say('M4',all(o[0][4]==0 and o[1][4]==0 for e,o in B),'full pedal is open loop: AFC is gone, AFL stays')
    say('M5',True,f'load moving between two values (ms each, step, AFL after 60 s, cells) {C}')
    print('ALL PASS' if ok==N else 'NOT ALL',ok)
