#!/usr/bin/env python3
"""Batch 63: the tables and single numbers without a definition once more (rows 442, 443), in the situations those rows left out.  emu_undefined_levers_more.py press | pull | start | heat | faults | startn | lift | slow
press: pedal from closed to 60 % in 3rd gear.  pull: full pedal from 2600 rpm in 3rd gear with the turbo model of emu_hot_air_full_pedal.py.  start: the first 12 s of a start at 20 C with 1.2 s of cranking (emu_real_start.py; tables only).
startn: the single numbers in the first 6 s of a start at 20 C.  lift: pedal released at 4000 rpm in 5th for 1.5 s, then pressed again.  slow: 5 s instead of 0.3 s in cruise and at idle.
heat: coolant 108 C and intake air 65 C, high load and idle.  faults: one sensor lost (air flow, pressure, intake air, coolant, front oxygen), high load.  Tables are raised by a tenth of the largest value, numbers moved a tenth up and down."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','mapping')]
import whole_car as W,change_and_compare as D,emu_undefined_tables_lever as L,emu_undefined_numbers_lever as N,constant_uses as C,emu_editor_limits as M,emu_knock_whole_program as K,emu_idle_whole_program as I,emu_one_press_19g as P,emu_hot_air_full_pedal as F,emu_real_start as RS
V=dict(rpm=2300.,speed=46.)
def press():
    c=W.Car('20.19e',dict(V,pedal=P.ped(12),map=400.,maf=K.volts('20.19e',23.)),gear=3,force={0x6354:90.,0x6350:88.,0x4144:88.}); c.drive(5000); c.state(dict(V,pedal=.95,map=250.,maf=K.volts('20.19e',11.5))); c.drive(900)
    def go(c,ms,each):
        t0=c.t; l=[.3]
        def f(cc,t):
            m=t-t0; seg,q=divmod(m//8,12); b=(q*12 if q<8 else 96-(q-8)*30) if m<700 else 0; r=2300+.6*m+b; l[0]+=(P.load(cc.plate)-l[0])/350; cc.rpm=r; cc.e.set({0x6624:r,0x679C:r})
            v=W.V(P.ped(min(45,45*m/200))); cc.good.update({W.PEDAL1:v,W.PEDAL2:v,W.MAP:cc.pressure(100+l[0]*640),W.MAF:W.V(K.volts('20.19e',r/60*l[0]))}); each(cc,t)
        c.drive(ms,f)
    return [('press',c,go,1000)]
def pull():
    B=F.B; s=dict(p=2.,rpm=2600.); d=[75.]; st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+14.4)*F.PSI,maf=B.volts('20.19e',min(430.,.095*(s['p']+14.4)*s['rpm']/60)),speed=20*s['rpm']/1000)
    c=W.Car('20.19e',{**st(1.15),'map':500.,'maf':1.75},gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6364:26.7,0x6898:14.4*F.PSI,0x689C:14.4*F.PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(40000)
    def go(c,ms,each):
        def f(cc,t):
            if t%10: return
            d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6200.,s['rpm']+11); g=F.at(B.HOLD,s['rpm'])+.55*(d[0]-60); s['p']+=max(-30.,min(F.at(B.RISE,s['rpm']),(g-s['p'])/.35))/100; c.state(st(4.4)); each(cc,t)
        c.drive(ms,f)
    return [('pull',c,go,3200)]
def start():
    c=RS.Start(start=20.); return [('start 20 C',c,lambda c,ms,each:c.run(ms,each),12000)]
def startn():
    c=RS.Start(start=20.); return [('start 20 C',c,lambda c,ms,each:c.run(ms,each),6000)]
def lift():
    st=lambda r,ped,l:dict(rpm=r,pedal=ped,map=100+l*640,maf=K.volts('20.19e',r/60*l),speed=r*.0385)
    c=W.Car('20.19e',st(4000.,1.5,.6),gear=5,force={0x6354:90.,0x6350:88.,0x4144:88.}); c.drive(8000)
    def go(c,ms,each):
        t0=c.t; l=[.6]
        def f(cc,t):
            m=t-t0; on=m>=1500; r=4000-.25*min(m,1500); l[0]+=((.6 if on else .17)-l[0])/150
            if m%10==0: cc.state(st(r,1.5 if on else .95,l[0]))
            each(cc,t)
        c.drive(ms,f)
    return [('lift',c,go,2800)]
def slow():
    c=K.Knock('20.19e',3000,.6); c.hold(0x6354,4,D.bits(90.)); c.drive(20000); i=I.Idle('20.19e',900.); i.run(20000)
    return [('cruise 5 s',c,None,5000),('idle 5 s',i,lambda c,ms,each:c.run(ms,each),5000)]
def heat():
    o=[]; c=K.Knock('20.19e',4400,2.4,iat=65.); c.hold(0x6354,4,D.bits(108.)); c.drive(6000); o.append(('4400/2.4 hot',c,None,300))
    c=I.Idle('20.19e',900.); c.hold(0x6354,4,D.bits(108.)); c.hold(0x6364,4,D.bits(65.)); c.run(6000); o.append(('idle hot',c,lambda c,ms,each:c.run(ms,each),300)); return o
def faults():
    o=[]
    for n,a,v in(('air flow lost',W.MAF,0),('pressure lost',W.MAP,0),('intake air lost',W.IAT,65535),('coolant lost',W.ECT,65535),('pedal 2 lost',W.PEDAL2,0)):
        c=W.Car('20.19e',K.state('20.19e',4400,2.4)); c.drive(4000); c.fault({a:v}); c.drive(6000); print(n,'codes',sorted({x for _,x in c.said(4000)}),[round(x,2) for x in D.see(c)]); o.append((n,c,None,300))
    return o
def work(m,what,group):
    """changes of one kind"""
    rom=M.ROMS['20.19e']; J={}; R={}
    if what=='t':
        for a in L.undefined():
            ch=L.raised(rom,a)
            if ch: J[a,'']=L.poke(ch)
    else:
        with Pool(6) as p: R={a:(k,r) for l in p.map(N.rows,C.PAGES,1) for a,k,*r in l}
        for a,(k,_) in R.items():
            for f in(1.1,.9):
                ch=N.change(rom,a,k,f)
                if ch: J[a,'up' if f>1 else 'down']=L.poke(ch)
    return J,R
if __name__=='__main__':
    m=sys.argv[1]; J,R=work(m,'t',16) if m!='startn' else ({},{})
    if m!='start': j,R=work(m,'n',16); J.update(j)
    o={}
    for n,c,go,ms in globals()[m]():
        for k,d in D.compare(c,J,ms,group=24,step=go).items(): o.setdefault(k,{})[n]=d
    print('%d changes tried, %d move an output'%(len(J),len(o)))
    for k in sorted(o): print('  0x%06X %-5s %s | %s'%(k[0],k[1] or 'table',L.text({n:d for n,d in o[k].items()}),str(R.get(k[0],''))[:150]))
