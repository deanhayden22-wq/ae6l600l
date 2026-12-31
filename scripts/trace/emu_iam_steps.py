#!/usr/bin/env python3
"""Row 305: IAM held at 1.0 to 0 in the whole program: what changes at cruise and at full pedal, without and with two learned knock cells under -2."""
import os,sys,struct
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_cold_engine_pull import st
I=(1.,.875,.75,.65,.55,.5,.45,.3,.125,0.); P=dict(cruise=(2800,.5,1.4,60),half=(3000,1.6,2.4,90),full3=(3200,2.6,4.4,65),full4=(4400,3.0,4.4,90),full6=(6000,2.6,4.4,120))
def f2i(v): return struct.unpack('>I',struct.pack('>f',v))[0]
def run(k):
    n,p,iam,cells,mode=k; rpm,load,ped,mph=P[p]; c=W.Car(n,st(n,rpm,load,ped,mph),gear=3,force={0x6354:90.,0x971C:0,0x9704:0})
    def hold(a,l,v): c.e.c.flen[a]=l; c.e.c.fval[a]=v; c.e.put(a,l,v)
    c.e.call(0xBDBCC,regs={4:0xFFFF3234},fregs={4:iam}); chk=c.e.u16(0x3238); hold(0x3234,4,f2i(iam)); hold(0x3238,2,chk); hold(0x971C,1,0); hold(0x9704,1,0); hold(0x36E8,2,0x01FE)
    def grid():
        for i in range(35): c.e.call(0xBDBCC,regs={4:0xFFFF0000|0x3248+8*i},fregs={4:-2.5})
    c.drive(45000)
    if cells: grid(); c.drive(3000); grid(); c.drive(1500)
    if mode: hold(0x3244,1,mode); c.drive(2500)
    v=lambda a:round(c.f(a),2)
    return k,dict(timing=v(0x7E90),fuel=round(14.7/c.f(0x7310),2),duty=v(0x5C98),target=round(c.f(0x5CA4)/51.715,1),torque=round(c.f(0x8558)),throttle=v(0x8CE0),cams=v(0x9164),flkc=v(0x828C),iam=v(0x3234),off=(c.b(0x5D06),c.b(0x5D07)),learned=c.b(0x3244)),dict(c.e.bad)
if __name__=='__main__':
    K=[('20.19e',q,i,0,0) for q in P for i in I]+[(n,'full4',i,0,0) for n in('stock','20.19c') for i in(1.,.55,.45,.3,0.)]+[('20.19e','full4',i,1,m) for i in(1.,.55,.45,.2) for m in(5,6)]
    with Pool(9) as p: Z=p.map(run,K,1)
    R={k:r for k,r,_ in Z}
    print('rom, state (rpm, load), IAM, all learned knock cells at -2.5, learning mode held | timing, commanded AFR, wastegate duty, target psi, torque request, plate, FLKC, IAM read back, boost cut flags, learning mode')
    for k in K: print('  ',k[0],k[1],P[k[1]][:2],*k[2:],'|',*[x for q,x in R[k].items() if q!='cams'])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    g=lambda q,i,n='20.19e',c=0,m=0:R[n,q,i,c,m]
    say('A0',not any(b for _,_,b in Z),'every function ran')
    say('A1',all(abs(g(q,1.)['timing']-g(q,.55)['timing']-.45*5.27)<.05 for q in('half','full3','full4','full6')),'timing at load 1.6 and over: 5.27 degrees x IAM, so 0.53 for every 0.1')
    say('A2',len({(g('cruise',i)['timing'],g('cruise',i)['fuel'],g('cruise',i)['throttle']) for i in I})==1,'cruise at load 0.5: IAM changes nothing')
    say('A3',all(g(q,.5)['fuel']==g(q,1.)['fuel'] and g(q,.45)['fuel']<g(q,.5)['fuel']-.7 for q in('half','full3','full4','full6')),'fuel changes in one step, under 0.5')
    say('A4',all(g(q,i)[x]==g(q,1.)[x] for q in P for i in I for x in('target','torque','throttle')),'boost target, torque request and throttle never change with IAM')
    say('A5',g('full4',.45,c=1,m=5)['duty']==0 and g('full4',.2,c=1,m=5)['duty']==0 and g('full4',.55,c=1,m=5)['duty']>5 and all(g('full4',i,c=1,m=6)['duty']>5 for i in(1.,.55,.45,.2)),'boost is cut under IAM 0.5 with learned cells at -2.5 in learning mode 5, never in mode 6 (IAM being learned)')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
