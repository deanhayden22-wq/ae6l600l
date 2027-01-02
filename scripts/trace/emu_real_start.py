#!/usr/bin/env python3
"""A start that really cranks.  log_replay.NORMAL (used by whole_car.Car) pins the cranking flag [726C] at 0, and the ECU loads the after-start fuel [7354] and [7374] only while that flag is 1.  Every start run in the whole program before this row was therefore too lean.
Here the flag is 1 for the first 1.2 s at 200 rpm, then the engine model of emu_idle_whole_program.py runs by itself.  The commanded mixture (FFB, 14.7 / [7310]) of both ways is compared with the starts in the raw 20.19 to 20.19g logs (folder L, not in the repo)."""
import csv,glob,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_idle_whole_program as I
L='/home/dean/personal/ae6l600l/logs/'; SEC=(2,4,6,8,10,15,20,30,45,60); F=lambda c:c*1.8+32
class Start(I.Idle):
    """crank ms at 200 rpm with [726C] = 1 (flag=False: pinned at 0 as before), then free"""
    def __init__(s,name='20.19e',start=20.,crank=1200,flag=True,**k): s.t00=None; s.crank=crank; s.flag=flag; super().__init__(name,200.,start=start,crank=0,**k)
    def engine(s,x=0.):
        if s.t00 is None: s.t00=s.t
        on=s.t-s.t00<s.crank
        if s.flag: s.hold(0x726C,1,int(on))
        super().engine(x)
        if on: s.true=s.rpm=200.; s.e.set({0x6624:200.,0x679C:200.})
def one(k):
    cool,flag=k; c=Start(start=cool,flag=flag); o={}; c.run(1200)
    def f(cc,t):
        s=(t-c.t00-1200)/1000
        if s in SEC: o[int(s)]=(round(14.7/max(.3,c.f(0x7310)),2),round(c.f(0x7354),2),round(c.f(0x7374),2),round(c.f(0x7A14)+c.f(0x7A18),2),round(c.true))
    c.run(SEC[-1]*1000+1,f); return k,o,dict(c.e.bad)
def logged():
    """(coolant F 2 s after the start, {second: FFB}) of every start with the car standing and the pedal up"""
    P={}
    for f in sorted(glob.glob(L+'**/*.csv',recursive=True)):
        if not any('20.19'+x in f for x in('/','_',' ','b','c','d','e','f','g')): continue
        R=[]
        try:
            for r in csv.DictReader(open(f,errors='replace')):
                try: R.append([float(r[k]) for k in('time','RPM','ECT','FFB','MPH','Accelerator')])
                except Exception: pass
        except Exception: continue
        for i in range(1,len(R)):
            if R[i-1][1]<350<=R[i][1]:
                t0=R[i][0]; w=[x for x in R[i:i+6000] if x[0]-t0<61]; d={}
                for x in w:
                    if x[4]>1 or x[5]>1: break
                    for s in SEC:
                        if abs(x[0]-t0-s)<.5: d.setdefault(s,[]).append(x[3])
                e=[x[2] for x in w if x[0]-t0>2]
                if len(d)>3 and e and w[min(len(w)-1,60)][1]>600: P[round(t0,1),e[0]]=(e[0],{s:st.median(v) for s,v in d.items()})
    return list(P.values())
if __name__=='__main__':
    C=(0.,20.,40.,60.,80.)
    with Pool(10) as p: lo=p.apply_async(logged); R={k:(o,b) for k,o,b in p.imap(one,[(c,f) for c in C for f in(True,False)],1)}; lo=lo.get()
    print(len(lo),'starts in the logs; commanded mixture (FFB) by seconds after the engine runs:',*SEC); err={True:[],False:[]}
    for c in C:
        q=[d for e,d in lo if abs(e-F(c))<=(12 if c<70 else 9)]
        m={s:(round(st.median(v),2),len(v)) for s in SEC if len(v:=[d[s] for d in q if s in d])>2}
        print('  %d C (%d F)'%(c,F(c))); print('     logs        ',' '.join('%5.2f'%m[s][0] if s in m else '  -  ' for s in SEC),' n =',max([n for _,n in m.values()],default=0))
        for fl in(True,False):
            o=R[c,fl][0]; print('     '+('real start  ' if fl else 'flag pinned '),' '.join('%5.2f'%o[s][0] if s in o else '  -  ' for s in SEC),' [7354] %.2f [7374] %.2f after 2 s'%o[2][1:3]); err[fl]+=[abs(o[s][0]-m[s][0]) for s in m if s in o and s<=30]
    a,b=(st.mean(err[k]) if err[k] else 9 for k in(True,False)); ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('S0',not any(v[1] for v in R.values()),'every function ran'); say('S1',all(R[c,False][0][2][1]==R[c,False][0][2][2]==0<R[c,True][0][2][2] for c in C),'the after-start fuel is loaded only when the cranking flag is 1')
    say('S2',err[True] and a<b/2,'distance from the logs in the first 30 s: %.2f AFR with a real start, %.2f with the flag pinned (%d points)'%(a,b,len(err[True])))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
