#!/usr/bin/env python3
"""Row 299: full pedal while the engine is still cold.  Start at 20 C, 40 s of light driving, then full pedal for 6 s at 3000 and at 5000 rpm, coolant held at -10 to 90 C.  What does the program hold back?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
ECT=(-10.,0.,10.,15.,20.,30.,40.,50.,60.,70.,80.,90.); T=('20.19e','20.19c','stock')
OUT={'timing':0x7E90,'target':0x5CA8,'duty':0x5C98,'fuel':0x7310,'torque':0x8558,'plate':0x8CE0,'cam target':0x9244,'cam duty':0x91C4}
QUIET={'P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138'}
def st(n,rpm,load,ped,spd): return dict(rpm=rpm,speed=spd,pedal=ped,map=min(1700.,100+load*640),maf=volts(n,load*rpm/60))
def one(k):
    n,ect=k; c=W.Car(n,st(n,2000,.4,1.4,60),force={0x6354:min(20.,ect),0x6350:ect,0x4144:ect})
    for a,l,v in((0x36E8,2,0x01FE),(0x971C,1,0),(0x9704,1,0),(0x971B,1,0),(0x971F,1,0),(0x9709,1,0)): c.e.c.flen[a]=l; c.e.c.fval[a]=v; c.e.put(a,l,v)
    c.drive(40000); o={}
    for s,x in(('cruise',None),('full pedal 3000',(3000,2.,3.8,80)),('back',(2000,.4,1.4,60)),('full pedal 5000',(5000,2.2,3.8,130))):
        if x: c.state(st(n,*x)); c.drive(6000)
        v={q:c.f(a) for q,a in OUT.items()}; v['target']/=51.71493; v['fuel']=14.7/v['fuel']; v['cut']=c.b(0x7D80); v['codes']=sorted({y[1] for y in c.said(5000)}-QUIET); o[s]=v
    return k,o
def fade(k):      # the part-load retard [8000]: seconds until it is gone
    s,e,rpm,load=k; c=W.Car('20.19e',st('20.19e',rpm,load,1.4,60),force={0x6354:s,0x6350:e,0x4144:e}); top=0; end=None
    def f(cc,t):
        nonlocal top,end
        if t%500==0:
            v=c.f(0x8000); top=max(top,v)
            if end is None and top>4.9 and v<.05: end=t/1000
    c.drive(115000,f); return k,round(top,2),end,round(rpm*load/60*(end or 0))
if __name__=='__main__':
    with Pool(9) as p: R=dict(p.map(one,[(n,e) for n in T for e in ECT],1)); F=p.map(fade,[(20.,50.,2000,.4),(20.,50.,2000,.7),(20.,50.,2600,.8),(40.,50.,2000,.4),(60.,60.,2000,.4),(75.,60.,2000,.4)],1)
    print('coolant C                          ',*[f'{a:6.0f}' for a in ECT])
    for n in T:
        for s in('cruise','full pedal 3000','full pedal 5000'):
            for q in OUT:
                v=[R[n,a][s][q] for a in ECT]
                if max(v)-min(v)>.05: print(f'{n:7}{s:17}{q:11}',*[f'{x:6.1f}' for x in v])
            c=[(a,R[n,a][s]['codes'],R[n,a][s]['cut']) for a in ECT if R[n,a][s]['codes'] or R[n,a][s]['cut']]
            if c: print('    ',n,s,c)
    print('part-load retard [8000]: start C, coolant C, rpm, load | most deg | gone after s | g of air by then'); [print('  ',*k,'|',t,'|',e,'|',g) for k,t,e,g in F]
    import defs,emu_editor_limits as M
    ok=[]; D=defs.load(); FP=('full pedal 3000','full pedal 5000')
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    def tab(n,ect):
        t=D.get('Timing Compensation Imm. Non-Cruise B (ECT)'); X=[(x-32)/1.8 for x in t.axes[0].read(M.ROMS[n])]; Y=t.read(M.ROMS[n]); i=next(i for i in range(15) if X[i]-1e-3<=ect<=X[i+1]+1e-3); return Y[i]+(Y[i+1]-Y[i])*(ect-X[i])/(X[i+1]-X[i])
    say('C0',not any(R[k][s]['cut'] for k in R for s in R[k]),'no fuel cut at any temperature')
    say('C1',all(R[n,e][s]['duty']<.1 for n in T[:2] for e in(-10.,0.,10.) for s in FP) and all(R[n,e][s]['duty']==R[n,90.][s]['duty'] for n in T[:2] for e in ECT if e>=20 for s in FP),'tune: no wastegate duty up to 10 C, the full warm duty from 20 C')
    w=max(abs(R[n,e][s]['timing']-R[n,90.][s]['timing']-tab(n,e)) for n in T for e in ECT for s in FP); say('C2',w<.05,f'full-pedal timing cold = warm + "Timing Compensation Imm. Non-Cruise B (ECT)" (largest difference {w:.3f})')
    say('C3',all(abs(R[n,e][s][q]-R[n,90.][s][q])<.02 for n in T for e in ECT for s in FP for q in('target','torque','plate')),'boost target, torque request and throttle do not depend on coolant')
    say('C4',all((R[n,e][s]['cam duty']<10)==(e<60) for n in T for e in ECT for s in FP),'cams parked below 60 C')
    say('C5',all(t>4.9 and e for k,t,e,g in F if k[0]<70) and F[-1][1]==0,'the 4.9 deg part-load retard ends by itself after every start below 70 C and does not exist after a warmer one')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
