#!/usr/bin/env python3
"""Row 301: battery 7 to 16.5 V as sensor counts in the whole program, at idle, cruise and full pedal: what is corrected, what stops?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,defs,emu_editor_limits as M
from emu_cold_engine_pull import st,QUIET
VOLT=(7.,8.,8.9,9.1,10.,11.,12.,13.,14.,15.,15.9,16.1,16.5); T=('20.19e','stock')
S={'idle':(800,.26,.95,0),'cruise':(2800,.6,1.75,90),'full pedal 5000':(5000,2.2,3.8,130),'full pedal 6500':(6500,2.1,3.8,150)}
OUT={'fuel pulse us':0x7D94,'timing':0x7E90,'target':0x5CA8,'duty':0x5C98,'plate':0x8CE0,'idle target':0x895C,'cam duty':0x91C4,'base fuel':0x7310}
def one(k):
    n,v=k; c=W.Car(n,st(n,*S['cruise']),force={0x6354:90.}); base=c.good[W.BATT]
    for a,l,x in((0x36E8,2,0x01FE),(0x971C,1,0),(0x9704,1,0),(0x971B,1,0),(0x971F,1,0),(0x9709,1,0)): c.e.c.flen[a]=l; c.e.c.fval[a]=x; c.e.put(a,l,x)
    c.drive(3000); ref=c.f(0x4130); o={}
    for s,x in S.items():
        c.state(st(n,*x)); c.good.update({W.BATT:round(base*v/ref)}); c.drive(25000 if s=='idle' else 12000)
        w={q:c.f(a) for q,a in OUT.items()}; w['target']/=51.71493; w['V']=c.f(0x4130); w['dead time ms']=((c.u16(0x4280)<<16)|c.u16(0x4282))*.00025; w['closed loop allowed']=c.b(0x7452)
        w['injector open %']=100*(w['fuel pulse us']/1000+w['dead time ms'])/(120000/x[0]); w['cut']=c.b(0x7D80); w['codes']=sorted({y[1] for y in c.said(5000)}-QUIET); o[s]=w
    return k,o
if __name__=='__main__':
    with Pool(9) as p: R=dict(p.map(one,[(n,v) for n in T for v in VOLT],1))
    print('volts                                    ',*[f'{a:6.1f}' for a in VOLT])
    for n in T:
        for s in S:
            for q in [*OUT,'dead time ms','injector open %','closed loop allowed']:
                v=[R[n,a][s][q] for a in VOLT]
                if max(v)-min(v)>.02: print(f'{n:7}{s:17}{q:20}',*[f'{x:6.2f}' for x in v])
    D=defs.load(); ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    t=D.get('Injector Latency_'); X=t.axes[0].read(M.ROMS['stock']); Y=t.read(M.ROMS['stock'])[1]
    def lat(v): i=next((i for i in range(4) if X[i]<=v<=X[i+1]),3); return Y[i]+(Y[i+1]-Y[i])*(v-X[i])/(X[i+1]-X[i])
    w=max(abs(R[k][s]['dead time ms']-lat(k[1])) for k in R for s in S); say('V1',w<.03,f'dead time = "Injector Latency_" at the battery voltage (largest difference {w:.3f} ms), same table in stock and tune')
    say('V2',all(abs(R[n,v][s]['fuel pulse us']/R[n,14.][s]['fuel pulse us']-1)<.005 for n in T for v in VOLT for s in S if s[:4]=='full'),'the fuel part of the pulse does not change at full pedal')
    say('V3',all(abs(R['20.19e',v][s][q]-R['20.19e',14.][s][q])<.02 for v in VOLT for s in S for q in('timing','target','duty','plate','idle target','cam duty')),'tune: timing, boost target, duty, throttle, idle target and cam duty do not look at the voltage')
    say('V4',max(R['20.19e',v]['full pedal 6500']['injector open %'] for v in VOLT if v>=11)<80,'tune, 6500 rpm at load 2.1: injectors open less than 80 % of the time from 11 V up')
    say('V5',not any(R[k][s]['codes'] or R[k][s]['cut'] for k in R for s in S),'no code and no fuel cut from 7 to 16.5 V')
    say('V6',[R['stock',v]['idle']['idle target'] for v in(11.,13.)]==[800.,700.],'stock raises idle to 800 rpm at low voltage; the tune idles there already')
    d=D.get('Ignition Dwell'); z=d.read(M.ROMS['20.19e']); g=lambda v: z[[8,10,12,14,16].index(v)]; print('  "Ignition Dwell" ms at 1000, 3000, 6500 rpm:',{v:[round(g(v)[i],1) for i in(1,5,12)] for v in(8,10,12,14,16)},'same in stock:',str(z)==str(d.read(M.ROMS['stock'])))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
