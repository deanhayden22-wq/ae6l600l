#!/usr/bin/env python3
"""Row 495: what does a SMALL sensor error do?  The whole program of 20.19e at four points, every sensor a little off, one at a time; each run warms up 45 s by itself.
Airflow +-5 % (air the same, the sensor wrong), pressure +-0.3 psi, intake air and coolant +-5 C, outside pressure +-0.2 psi, battery +-0.5 V, pedal +-1 %.  The front O2 sensor is held, so closed loop does not correct here; on the car it takes back an airflow error in closed loop.
Shown: change of load, timing, commanded fuel (factor), injector time us (with dead time), plate, boost target psi, duty."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M
W,K=M.W,M.K; PSI=51.715
# rpm, psi absolute, pedal %, airflow g/s (None: from the sensor volts), coolant C, intake air C, km/h
P={'light cruise, 2600, load 0.5':(2603,6.67,7.45,2.02,82.,25.,82.,4),'highway, 3000, load 0.9':(2995,11.46,17.65,2.52,81.,25.,112.,5),'roll-on, 3300, load 1.5':(3300,17.,40.,None,90.,30.,120.,5),'full pedal, 4400, load 2.4':(4400,31.,95.,None,90.,35.,110.,4)}; LD={'roll-on, 3300, load 1.5':1.5,'full pedal, 4400, load 2.4':2.4}
E=(('airflow reads 5 % high','air',1.05),('airflow reads 5 % low','air',.95),('pressure reads 0.3 psi high','map',.3),('pressure reads 0.3 psi low','map',-.3),('intake air reads 5 C high','iat',5.),('intake air reads 5 C low','iat',-5.),('coolant reads 5 C high','ect',5.),('coolant reads 5 C low','ect',-5.),
 ('outside pressure reads 0.2 psi high','atm',.2),('outside pressure reads 0.2 psi low','atm',-.2),('pedal 1 % more','ped',1.),('pedal 1 % less','ped',-1.),('battery reads 0.5 V high','bat',.5),('battery reads 0.5 V low','bat',-.5))
SEE=(('load',0x63F8,1.,.005),('timing',0x7E90,1.,.1),('fuel factor',0x7310,1.,.003),('injector us',None,1.,3.),('plate',0x8CE0,1.,.2),('boost target psi',0x5CA4,1/PSI,.05),('duty',0x5C98,1.,.3))
def run(k):
    p,e=k; r,psi,ped,v,ect,iat,kmh,g=P[p]; d={'air':1.,'map':0.,'iat':0.,'ect':0.,'atm':0.,'ped':0.,'bat':0.}
    if e is not None: d[E[e][1]]=E[e][2]
    gs=LD[p]*r/60 if v is None else grams('20.19e',v); f={**M.WARM,0x6364:iat+d['iat'],0x6350:ect+d['ect'],0x6354:ect+d['ect'],0x4144:ect+d['ect'],0x6898:(14.4+d['atm'])*PSI,0x689C:(14.4+d['atm'])*PSI,0x4130:14.+d['bat']}
    c=W.Car('20.19e',dict(rpm=float(r),speed=kmh,pedal=1.018+(ped+d['ped'])/52.7,map=(psi+d['map'])*PSI,maf=K.volts('20.19e',gs*d['air'])),gear=g,force=f); c.drive(45000)
    return k,[c.f(a)*s if a else c.f(0x7D84) for _,a,s,_ in SEE]
def grams(n,v):
    K.volts(n,50.); x,y=K.XY[n]; return next(y[i]+(y[i+1]-y[i])*(v-x[i])/(x[i+1]-x[i]) for i in range(len(x)-1) if x[i+1]>=v)
if __name__=='__main__':
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p: R=dict(p.imap_unordered(run,[(p,e) for p in P for e in (None,*range(len(E)))],1))
    for p in P:
        b=R[p,None]; print('\n'+p+':',', '.join('%s %.2f'%(s[0],x) for s,x in zip(SEE,b)))
        for i,e in enumerate(E): print('  %-36s %s'%(e[0],', '.join('%s %+.*f'%(s[0],3 if s[0] in('load','fuel factor') else 0 if s[0]=='injector us' else 1,x-y) for s,x,y in zip(SEE,R[p,i],b) if abs(x-y)>=s[3]) or 'nothing'))
