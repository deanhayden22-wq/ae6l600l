#!/usr/bin/env python3
"""Row 294: intake air -20 to 95 C as sensor volts in the whole program, at idle, cruise and full pedal: what moves?"""
import os,struct,sys
from multiprocessing import Pool
sys.path[:0]=[os.path.dirname(os.path.abspath(__file__)),os.path.join(os.path.dirname(os.path.abspath(__file__)),'..')]
import whole_car as W,defs,emu_editor_limits as M
from emu_knock_whole_program import volts
D=defs.load(); t=D.get('Intake Temp Sensor Scaling'); X=list(t.axes[0].read(M.ROMS['stock'])); Y=[(y-32)/1.8 for y in t.read(M.ROMS['stock'])]
def count(c):
    i=next(i for i in range(len(X)-1) if Y[i]>=c>=Y[i+1] and Y[i]>Y[i+1]); return round((X[i]+(X[i+1]-X[i])*(c-Y[i])/(Y[i+1]-Y[i]))/5*65536)
ST={'idle':(800,.26,.95,0),'cruise':(2800,.6,1.75,90),'full pedal 3000':(3000,2.,3.8,80),'full pedal 5000':(5000,2.2,3.8,130)}
AIR=(-20.,-10.,0.,5.,10.,20.,40.,80.); T=('20.19e','20.19c','stock')
OUT={'timing':0x7E90,'target':0x5CA8,'duty':0x5C98,'fuel':0x7310,'pulse':0x7D94,'idle rpm':0x895C,'plate':0x8CE0,'cam':0x9244,'load':0x63F8}
QUIET={'P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138'}
def one(k):
    n,s,air=k; rpm,load,ped,spd=ST[s]
    c=W.Car(n,dict(rpm=rpm,speed=spd,pedal=ped,map=min(1700.,100+load*640),maf=volts(n,load*rpm/60)),force={0x6354:90.},raw={W.IAT:count(air)})
    for a,l,v in((0x36E8,2,0x01FE),(0x971C,1,0),(0x9704,1,0),(0x971B,1,0),(0x971F,1,0),(0x9709,1,0)): c.e.c.flen[a]=l; c.e.c.fval[a]=v; c.e.put(a,l,v)
    c.drive(14000); o={q:c.f(a) for q,a in OUT.items()}; o['target']/=51.71493; o['air']=c.f(0x6364); o['codes']=sorted({x[1] for x in c.said(5000)}-QUIET); return k,o
if __name__=='__main__':
    with Pool(9) as p: R=dict(p.map(one,[(n,s,a) for n in T for s in ST for a in AIR],1))
    ok=N=0
    def say(n,good,txt):
        global ok,N
        N+=1; ok+=bool(good); print(n,'PASS' if good else 'FAIL',txt)
    print('intake air C        ',*[f'{a:6.0f}' for a in AIR])
    for n in T:
        for s in ST:
            for q in('timing','target','duty'):
                v=[R[n,s,a][q] for a in AIR]
                if max(v)-min(v)>.05 and (q!='duty' or s!='idle'): print(f'{n:7}{s:16}{q:8}',*[f'{x:6.1f}' for x in v])
    say('A0',all(abs(R[k]['air']-k[2])<.6 and not R[k]['codes'] for k in R),'the sensor volts give the wanted temperature; no code between -20 and 80 C')
    same=[q for q in('fuel','pulse','idle rpm','plate','cam','load') if all(max(R[n,s,a][q] for a in AIR)-min(R[n,s,a][q] for a in AIR)<1e-3*max(1,abs(R[n,s,20.][q])) for n in T for s in ST)]
    say('A1',len(same)==6,f'not moved by intake air in any state: {same}')
    say('A2',all(max(R[n,'idle',a]['timing'] for a in AIR)-min(R[n,'idle',a]['timing'] for a in AIR)<.01 for n in T),'idle timing is not moved')
    tab={n:D.get('Timing Compensation A (IAT)').read(M.ROMS[n]) for n in T}; ax=[(x-32)/1.8 for x in D.get('Timing Compensation A (IAT)').axes[0].read(M.ROMS['stock'])]
    def look(n,c): i=next(i for i in range(15) if ax[i]<=c<=ax[i+1]); y=tab[n]; return y[i]+(y[i+1]-y[i])*(c-ax[i])/(ax[i+1]-ax[i])
    act=lambda load: min(1.,max(0.,(load-.4)/.2))      # 'Activation' table of all three ROMs: 0 to load 0.4, 1 from 0.6
    w=max(abs((R[n,s,a]['timing']-R[n,s,10.]['timing'])-act(R[n,s,a]['load'])*(look(n,R[n,s,a]['air'])-look(n,R[n,s,10.]['air']))) for n in T[:2] for s in ST if s!='idle' for a in AIR)
    say('A3',w<.03,f'timing follows "Timing Compensation A (IAT)" times its activation (0 to load 0.4, full from 0.6) in the tune (largest difference {w:.3f} deg)')
    say('A4',all(abs(R[n,'full pedal 3000',a]['target']-R[n,'full pedal 3000',20.]['target'])<.02 for n in T[:2] for a in AIR if a>=0) and R['20.19e','full pedal 3000',-10.]['target']<R['20.19e','full pedal 3000',0.]['target'],'the boost target falls only below freezing in the tune')
    print('ALL PASS' if ok==N else 'FAIL',N)
