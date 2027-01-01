#!/usr/bin/env python3
"""Row 314: what the program does with a 5 Hz swing of engine speed (2nd gear, the strongest swings of the logs), of the pedal, or of both.  About 1 minute.  Logs: steady_pedal_swings_in_logs.py."""
import math,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
OUT={'plate target':(0x8CE0,1.),'timing':(0x7E90,1.),'torque request':(0x8558,1.),'command AFR':(0x7310,None),'tip-in pulses':(0x7C5C,1.)}
def go(k):
    n,rpm,ar,ap,hz=k; load=.42; PED=1.33
    def st(t,on=1): s=on*math.sin(2*math.pi*hz*t/1000); return dict(rpm=rpm+ar*s,pedal=PED+ap*.032*s,map=370.,maf=volts(n,load*rpm/60),speed=15.8*(rpm+0*ar*s)/1000)
    c=W.Car(n,st(0,0),gear=2,force={0x6354:90.,0x971C:0,0x9704:0}); c.drive(48000); o={q:[] for q in OUT}; tip=[c.b(0x7C5C),0]; t0=c.t
    def f(_,t):
        x=t-t0
        if x%10==0: c.state(st(x))
        nb=c.b(0x7C5C); tip[1]+=max(0,nb-tip[0]); tip[0]=nb
        if x>2000 and x%5==0:
            for q,(a,m) in OUT.items():
                if q!='tip-in pulses': v=c.f(a); o[q].append((x,14.7/v if m is None else v))
    c.drive(6000,f); r={}
    for q,v in o.items():
        if not v: continue
        m=sum(y for _,y in v)/len(v); a=2*sum((y-m)*math.sin(2*math.pi*hz*x/1000) for x,y in v)/len(v); b=2*sum((y-m)*math.cos(2*math.pi*hz*x/1000) for x,y in v)/len(v)
        r[q]=(round(m,2),round(math.hypot(a,b),3),round(-math.degrees(math.atan2(b,a))/360/hz*1000))      # mean, amplitude at hz, delay ms behind the swing put in
    return k,r,tip[1],dict(c.e.bad)
K=[('20.19e',2400.,50.,0.,5.)]+[('20.19e',2400.,0.,a,5.) for a in(.3,.6,.9,1.3)]+[('20.19c',2400.,50.,0.,5.),('20.19c',2400.,0.,1.3,5.),('stock',2400.,50.,0.,5.),('stock',2400.,0.,.9,5.),('stock',2400.,0.,1.3,5.),('stock',2400.,0.,2.,5.),('20.19e',1600.,50.,0.,5.),('20.19e',2400.,50.,1.3,5.)]
if __name__=='__main__':
    with Pool(9) as p: Z=p.map(go,K,1)
    R={k:(r,t) for k,r,t,_ in Z}; ok=[]
    print('rom, rpm, swing of rpm +-, of the pedal +- %, Hz | mean, size, delay in ms behind the swing (minus sign or over 100 ms = opposite) | tip-in pulses in 6 s')
    for k,(r,t) in R.items(): print('  ',*k,'|',', '.join('%s %.4g +-%.2f %d ms'%(q,*v) for q,v in r.items()),'|',t)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    a,b,s=R['20.19e',2400.,50.,0.,5.],R['20.19e',2400.,0.,1.3,5.],R['stock',2400.,0.,1.3,5.]
    say('T0',not any(z[3] for z in Z),'every function ran')
    say('T1',a[0]['plate target'][1]<.2 and a[0]['timing'][1]<.1 and a[1]==0,'pedal still, rpm swings by 50 at 5 Hz: plate, timing, fuel stay still.  The program neither feeds nor damps it')
    say('T2',b[0]['torque request'][1]>.1*b[0]['torque request'][0],'pedal swings by 1.3 %%: torque request by +- %.0f %%, plate by +- %.1f, %d ms behind'%(100*b[0]['torque request'][1]/b[0]['torque request'][0],b[0]['plate target'][1],b[0]['plate target'][2]))
    say('T3',b[1]>40 and s[1]==0,'the same foot sets off %d tip-in pulses in 6 s in 20.19e, %d in stock'%(b[1],s[1]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
