#!/usr/bin/env python3
"""Row 300: coolant 85 to 125 C at idle, cruise and full pedal in the whole program: what changes, from which temperature?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_cold_engine_pull import st,OUT,QUIET
ECT=(85.,90.,95.,98.,100.,102.,105.,108.,110.,112.,115.,120.,125.); T=('20.19e','20.19c','stock')
S={'idle':(800,.26,.95,0),'cruise':(2800,.75,1.75,90),'full pedal 3000':(3000,2.,3.8,80),'full pedal 5000':(5000,2.2,3.8,130)}
OUT=dict(OUT,**{'idle target':0x895C,'hot fuel':0x7A20,'CL target':0x77C8})
HOT=[(r,l,p) for r in(2000,2600,3000) for l,p in((.3,1.4),(.6,1.4),(1.,2.))]
def gate(k):      # which rpm, load and pedal bring the hot enrichment at 106 C
    r,l,p=k; c=W.Car('20.19e',st('20.19e',r,l,p,90),force={0x6354:40.,0x6350:106.,0x4144:106.}); c.drive(15000); return k,round(c.f(0x7A20),2),round(c.f(0x62DC)/.84,1),c.b(0x7452),c.f(0x7A24),round(c.f(0x62F8),1)
def one(k):
    n,ect=k; c=W.Car(n,st(n,*S['cruise']),force={0x6354:40.,0x6350:ect,0x4144:ect})
    for a,l,v in((0x36E8,2,0x01FE),(0x971C,1,0),(0x9704,1,0),(0x971B,1,0),(0x971F,1,0),(0x9709,1,0)): c.e.c.flen[a]=l; c.e.c.fval[a]=v; c.e.put(a,l,v)
    c.drive(20000); o={}
    for s,x in S.items():
        c.state(st(n,*x)); c.drive(12000)
        v={q:c.f(a) for q,a in OUT.items()}; v['target']/=51.71493; v['fuel']=14.7/v['fuel']; v['closed loop allowed']=c.b(0x7452); v['cut']=c.b(0x7D80); v['codes']=sorted({y[1] for y in c.said(5000)}-QUIET); v['fans']=c.b(0x8E0A)+c.b(0x8E0B); o[s]=v
    return k,o
if __name__=='__main__':
    import defs,emu_editor_limits as M
    with Pool(9) as p: R=dict(p.map(one,[(n,e) for n in T for e in ECT],1)); G=p.map(gate,HOT,1)
    print('coolant C                                   ',*[f'{a:6.0f}' for a in ECT])
    for n in T:
        for s in S:
            for q in [*OUT,'fans','closed loop allowed']:
                v=[R[n,a][s][q] for a in ECT]
                if max(v)-min(v)>.05: print(f'{n:7}{s:17}{q:20}',*[f'{x:6.1f}' for x in v])
    ok=[]; D=defs.load(); FP=('full pedal 3000','full pedal 5000')
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    def tab(n,ect):
        t=D.get('Timing Compensation Imm. Non-Cruise B (ECT)'); X=[(x-32)/1.8 for x in t.axes[0].read(M.ROMS[n])]; Y=t.read(M.ROMS[n]); i=next((i for i in range(15) if X[i]-1e-3<=ect<=X[i+1]+1e-3),None); return Y[15] if i is None else Y[i]+(Y[i+1]-Y[i])*(ect-X[i])/(X[i+1]-X[i])
    say('H0',not any(R[k][s]['cut'] or R[k][s]['codes'] for k in R for s in S),'no fuel cut and no code up to 125 C')
    w=max(abs(R[n,e][s]['timing']-R[n,85.][s]['timing']-tab(n,e)) for n in T for e in ECT for s in ('cruise',*FP)); say('H1',w<.05,f'timing falls by "Timing Compensation Imm. Non-Cruise B (ECT)" (largest difference {w:.3f} deg): 2.1 at 100 C, 3.9 from 110 C')
    say('H2',all(abs(R[n,e][s]['hot fuel']-x)<.001 for n in T for e,x in((100.,0),(102.,.1),(105.,.2),(125.,.2)) for s in FP),'enrichment +0.10 at 102 C, +0.20 from 105 C, at cruise with load .75 too')
    say('H3',all(abs(R[n,e][s][q]-R[n,85.][s][q])<.02 for n in T for e in ECT for s in FP for q in('target','duty','torque','plate')),'boost target, duty, torque request and throttle are not reduced at any temperature')
    say('H4',all((R[n,e]['cruise']['cam duty']<10)==(e>=115) for n in T for e in ECT),'cams parked at 115 C, not at 112')
    print('  106 C: rpm, load, pedal V | hot enrichment, throttle %, closed loop allowed, load limit, plate above idle plate deg'); [print('  ',*k,'|',*x) for k,*x in G]
    import desc_types; t=desc_types.read_table(M.ROMS['20.19e'],0x0AD0F0); X=t['axes']['x']; Y=t['values']; lim=lambda r: next(Y[i]+(Y[i+1]-Y[i])*(r-X[i])/(X[i+1]-X[i]) for i in range(15) if X[i]<=r<=X[i+1])
    say('H5',all(x[0]==(.2 if x[4]>=lim(k[0]) else 0) and x[3]==0 and x[2]==(x[0]==0) for k,*x in G) and G[6][1]==.2,'the load limit is 0 on this manual car; plate opening above idle against table 0x0AD0F0 (rpm) alone decides: at 3000 rpm it comes from load 0.3 on; closed loop ends with it')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
