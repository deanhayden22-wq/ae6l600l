#!/usr/bin/env python3
"""Row 575: the air path past the throttle is closed with the engine off and nothing is cleared.  The engine model carries the winter air; repaired = 1.5 (1.2 to 1.8) g/s less (item 752).
Kept cells are written with the ROM's own record write 0x0BDBCC: quick part [3428] (A/C: [3430]), floor air [345C], flag [3470] (1 = has learned before, as on the car; 0 = after "clear codes", 0x054FD6).
  start   the first start: flare, lowest speed after it, settling
  learn   25 s of warm idle (long: 100 s, to see that the block lasts), quick part already at 0.6 (cleared: 1.4): does the count [346C] move, which the floor air needs (over 100) at key-off
  return  pedal off at 2000 rpm in neutral, once with the learned air the car has on that day, once with all it needs
first_start_after_repair.py start|learn|long|return [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W, emu_idle_whole_program as I, emu_real_start as RS
E,G='20.19e','20.19g'
def rec(c,*q):
    for a,v in q: c.e.steps=0; c.e.call(0xBDBCC,regs={4:0xFFFF0000|a},fregs={4:float(v)})
def kept(c,quick=0.,floor=0.,ac=0.,flag=1):
    """A damaged record clears them all, so the ROM's own check 0x055000 must accept them.  The flag going 0 -> 1 zeroes the quick parts (item 142), so those are written 200 ms later."""
    rec(c,(0x3428,0.),(0x3430,0.),(0x3438,0.),(0x345C,floor),(0x3464,0.)); c.e.put(0x346C,4,0x0000FFFF); c.e.put(0x3470,2,flag<<8|(flag^255))
    c.e.steps=0; c.e.call(0x55000); assert c.e.c.R[0]&255==0,'the ROM calls the kept idle-air records damaged'
    c.run(200); rec(c,(0x3428,quick),(0x3430,ac)); c.run(20); assert abs(c.f(0x3428)-quick)<.01 and abs(c.f(0x345C)-floor)<.01 and c.e.b(0x3470)==flag
def start(k):
    name,cool,air,quick,ac,load=k; c=RS.Start(name,cool,leak=air); t0=c.t
    if load: c.hold(0x5BE3,1,1); c.load=load
    kept(c,quick,0.,ac)
    lo=[9999,0]; top=[0,0]; r=[]; low=[0]; used=[None]
    def each(cc,t):
        ms=t-t0
        if ms>1300:
            if used[0] is None: used[0]=round(c.f(0x8A14),2)
            if c.true>top[0]: top[:]=[c.true,ms]; lo[:]=[9999,0]
            elif c.true<lo[0]: lo[:]=[c.true,ms]
            if c.true<c.f(0x895C)-100: low[0]+=1
        if ms in(2000,5000,10000,20000): n=c.now(); r.append((ms//1000,n['rpm'],n['target'],n['thr'],n['maf'],round(c.f(0x8A14),2)))
    c.run(20001-(c.t-t0),each); return k,used[0],[round(x) for x in top],[round(x) for x in lo],low[0],r,len(c.e.bad)
def learn(k):
    air,flag,ac,secs=k; c=I.Idle(E,900.,leak=air)
    if ac: c.hold(0x5BE3,1,1); c.load=8.
    kept(c,(.6 if flag else 1.4) if air else 0.,ac=ac,flag=flag); c.e.put(0x67EC,2,60000); r=[]
    for s in range(5): c.run(secs*200); n=c.now(); r.append(((s+1)*secs//5,n['rpm'],n['thr'],round(c.f(0x8998),2),round(c.f(0x8A14),2),round(c.f(0x3464),2),c.u16(0x346C)))
    return k,r,len(c.e.bad)
def ret(k):
    air,quick,floor=k; c=I.Idle(E,900.,leak=air); kept(c,quick,floor); c.run(4000); c.good.update({W.PEDAL1:W.V(1.25),W.PEDAL2:W.V(1.25)}); c.run(1500)
    c.true=c.rpm=2000.; c.good.update({W.PEDAL1:W.V(.95),W.PEDAL2:W.V(.95)}); lo=[9999]
    def each(cc,t): lo[0]=min(lo[0],c.true)
    c.run(6000,each); return k,round(c.f(0x8A14)+c.f(0x345C),2),round(lo[0]),c.now()['rpm'],len(c.e.bad)
ok=[]
def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t,flush=True)
if __name__=='__main__':
    w=sys.argv[1]; n=int(sys.argv[2]) if len(sys.argv)>2 else 4
    J={'start':[(E,t,a,b,0.,0.) for t in(0.,20.,80.) for a,b in((0.,0.),(-1.5,0.),(-1.8,-.6))]+[(E,80.,0.,0.,0.,8.),(E,80.,-1.8,-.6,-1.,8.),(G,80.,-1.8,-.6,0.,0.)],
       'learn':[(0.,1,0.,25),(-.6,1,0.,25),(-1.2,1,0.,25),(-1.5,1,0.,25),(-1.8,1,0.,25),(-1.5,0,0.,25),(-1.5,1,1.,25)],'long':[(-1.2,1,0.,100),(-1.5,1,0.,100)],'return':[(0.,0.,0.),(-1.5,0.,0.),(-1.5,.6,0.),(-1.5,0.,1.6)]}[w]
    with Pool(n) as p: R=p.map({'start':start,'learn':learn,'long':learn,'return':ret}[w],J,1)
    say(w[0]+'0',not any(r[-1] for r in R),'every function ran')
    if w=='start':
        print('file, coolant C, air against winter, quick, A/C part, A/C Nm | learned in use | highest rpm, ms | lowest after it, ms | ms over 100 rpm under target | (s, rpm, target, throttle %, airflow, [8A14])')
        for k,u,a,b,l,r,_ in R: print(*k,'|',u,'|',*a,'|',*b,'|',l,'|',*r)
        Q={r[0]:r for r in R}; say('s1',all(abs(r[1]-(k[3]+(k[4] if k[5] else 0)))<.1 for k,r in Q.items()),'the learned value written is the one the ROM used')
        m=min(r[3][0] for k,r in Q.items() if k[2]<0); say('s2',m>300 and all(abs(r[5][-1][1]-r[5][-1][2])<100 for r in R),'no start stalls: lowest %d rpm, all within 100 rpm of target after 20 s'%m)
        d=Q[E,80.,-1.5,0.,0.,0.][5][-1]; say('s3',3.<d[3]<4.6,'repaired model idles at %.1f %% throttle; the summer logs 3.9 to 4.3 %%'%d[3])
    if w in('learn','long'):
        print('air against winter, flag, A/C part, s | (s, rpm, throttle %, feedback [8998], learned [8A14], average [3464], count [346C])')
        for k,r,_ in R: print(*k,'|',*r)
        Q={r[0]:r[1][-1] for r in R}; big=[z for k,z in Q.items() if k[0]<-1 and k[1] and not k[2]]
        say(w[:2]+'1',all(z[6]==0 and abs(z[4]-.6)<.01 and z[3]>.1 for z in big),'repaired, not cleared, 1.2 g/s or more: quick part at its cap of 0.6, feedback %s, count 0'%', '.join('%.2f'%z[3] for z in big))
        if w=='learn': say('l2',Q[0.,1,0.,25][6]>4,'nothing changed: the count runs, %d in 25 s'%Q[0.,1,0.,25][6]); say('l3',Q[-1.5,0,0.,25][6]>4,'repaired and cleared: the count runs, %d, learned %.2f'%(Q[-1.5,0,0.,25][6],Q[-1.5,0,0.,25][4]))
    if w=='return':
        print('air against winter, quick, floor | learned in all | lowest rpm | after 6 s')
        for r in R: print(*r[0],'|',*r[1:4])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
