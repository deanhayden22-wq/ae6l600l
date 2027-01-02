#!/usr/bin/env python3
"""Row 529: the neutral, clutch, brake or stop light switch stuck at the wrong value (names: items 216, 217), whole program of 20.19e.  Driving states with fixed engine speed and load, 30 s each; the idle with the engine model of row 288.
Shown: what is different from the same run with the right value.   stuck_switch.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M,emu_idle_whole_program as I
W,K=M.W,M.K
SW={'neutral':0x65C0,'clutch':0x65D0,'brake':0x5FC4,'stop light':0x65BE}
S=lambda r,v,p,mp,g:dict(rpm=float(r),speed=v,pedal=p,map=mp,maf=K.volts('20.19e',g))
CRU=S(2600,90.,1.45,420.,21.); PULL=S(4000,140.,4.4,1650.,175.); LIFT=S(3000,105.,1.,200.,7.)
RUN={'cruise 2600 rpm':[(CRU,30000)],'full pedal 4000 rpm':[(CRU,3000),(PULL,20000)],'press':[(CRU,3000),(PULL,700)],'lift, rpm jumps up 400 as with the clutch down':[(CRU,3000),(LIFT,500)],'lift in gear, rpm falling':[(CRU,3000),*[({**LIFT,'rpm':2590.-10*i},20) for i in range(25)]],'lift, 3 s later':[(CRU,3000),(LIFT,3000)],'pedal back after a lift':[(CRU,2000),(LIFT,3000),(CRU,400)]}
OUT=(('timing',0x7E90,.3),('fuel factor',0x7310,.01),('plate',0x62DC,.4),('duty',0x5C98,1.),('boost target mm',0x5CA4,5.),('torque request',0x8558,3.),('pulse us',0x7D94,40.),('idle target rpm',0x895C,10.),('load',0x63F8,.02))
def see(c): return [round(c.f(a),3) for _,a,_ in OUT]+[c.b(0x7D80)&15]
def run(k):
    where,sw=k
    if where=='idle':
        c=I.Idle('20.19e',900.); right={0x65C0:1}.get(SW.get(sw),0); c.run(15000); t0=c.t
        if sw: c.hold(SW[sw],1,1-right)
        lo=[9e9]; hi=[0]
        def f(cc,t): lo[0]=min(lo[0],c.true); hi[0]=max(hi[0],c.true)
        c.run(20000,f); return k,see(c)+[round(c.true),round(lo[0]),round(hi[0])],sorted({q for _,q in c.said(t0)})
    c=W.Car('20.19e',CRU,gear=4,force={**M.WARM,0x653C:1.,0x6552:1,**{a:0 for a in SW.values()}})
    if sw: c.e.c.flen[SW[sw]]=1; c.e.c.fval[SW[sw]]=1; c.e.put(SW[sw],1,1)
    c.drive(45000); t0=c.t if hasattr(c,'t') else 0
    for st,ms in RUN[where]: c.state(st); c.drive(ms)
    return k,see(c),sorted({q for _,q in c.said(0)})
if __name__=='__main__':
    J=[(w,s) for w in(*RUN,'idle') for s in(None,*SW)]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p: R={k:(v,q) for k,v,q in p.imap_unordered(run,J,1)}
    for w in(*RUN,'idle'):
        b,cb=R[w,None]; print('\n%s, all right: %s, channels cut %d%s'%(w,', '.join('%s %g'%(o[0],x) for o,x in zip(OUT,b)),b[9],', rpm %d (%d to %d)'%tuple(b[10:]) if w=='idle' else ''))
        for s in SW:
            v,q=R[w,s]; d=['%s %+g'%(o[0],round(x-y,2)) for o,x,y in zip(OUT,v,b) if abs(x-y)>o[2]]+(['channels cut %d'%v[9]] if v[9]!=b[9] else [])+(['rpm %d (%d to %d)'%tuple(v[10:])] if w=='idle' and abs(v[10]-b[10])>10 else [])+(['codes more '+' '.join(sorted(set(q)-set(cb)))] if set(q)-set(cb) else [])
            print('   %s wrong: %s'%(s,', '.join(d) or 'no difference'))
