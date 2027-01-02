#!/usr/bin/env python3
"""Row 484: the tables at the points the car really uses.  log_points.py gives the middle values of pedal, pressure, airflow sensor volts, coolant and intake air in the most used cells of the logs; the whole program of 20.19e is set to them.
First: are timing, load, torque request and plate there what was logged?  Then every table of ECUFlash a tenth up and down, as in item 662.
emu_tables_at_real_points.py check;   emu_tables_at_real_points.py OUT.json"""
import json,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_what_each_table_moves as P,emu_what_tables_move_more as M,emu_tables_without_effect_again as A
W=M.W; C5=lambda f:(f-32)/1.8
# rpm, load, psi absolute, pedal %, airflow V, coolant F, intake air F, speed km/h; logged timing, torque request, plate (log_points.py; speed from the gearing)
LOG={'coasting 2200':(2205,.25,4.06,0.,1.58,179.6,78.8,55.,20.,0.,8.24),'light cruise 2200':(2218,.49,6.67,7.06,1.92,181.4,80.6,70.,27.,62.4,13.73),'light cruise 2600':(2603,.49,6.67,7.45,2.02,179.6,77.,82.,27.5,58.7,15.29),
 'light cruise 3000':(2995,.49,6.67,7.84,2.10,179.6,68.,95.,28.,56.6,16.08),'highway 3000':(2995,.93,11.46,17.65,2.52,177.8,50.,112.,20.5,163.8,23.53),'highway 3300':(3281,.94,11.6,17.65,2.60,177.8,53.6,124.,20.5,157.9,23.53),'highway climb 3300':(3279,1.2,14.06,21.18,2.76,177.8,53.6,124.,20.,204.7,26.67)}
def car(k):
    r,l,p,ped,v,ect,iat,kmh,*_=LOG[k]; f={**M.WARM}
    for a in(0x6350,0x6354,0x4144): 
        if a in f: f[a]=C5(ect)
    f[0x6364]=C5(iat); c=W.Car('20.19e',dict(rpm=float(r),speed=kmh,pedal=(1.018+ped/52.7) if ped else .8,map=p*51.715,maf=v),gear=5 if 'highway' in k else 4,force=f); c.drive(45000); return c   # the after-start fuel fades for about 40 s
def chk(k): c=car(k); return k,[c.f(a) for a in(0x63F8,0x64D8,0x8558,0x8CE0,0x7E90,0x7310)]
def job(k):
    c=car(k); J={(n,x):f for n,t in P.tables().items() for x,f in A.edits(t).items() if x in('+10%','-10%')}; D.OUT=M.bare; o={}
    for (t,x),d in D.compare(c,J,800,group=6,workers=2).items(): o.setdefault(t,{})[x]=d
    return k,o
if __name__=='__main__':
    with Pool(4) as p:
        if sys.argv[1]=='check':
            print('point: emulated | logged'); bad=0
            for k,v in p.map(chk,LOG,1):
                q=LOG[k]; print('  %-20s load %.2f | %.2f   pedal %.1f | %.1f   torque %.0f | %.0f   plate %.1f | %.1f   timing %.1f | %.1f   mixture factor %.2f'%(k,v[0],q[1],v[1],q[3],v[2],q[9],v[3],q[10],v[4],q[8],v[5])); bad+=abs(v[4]-q[8])>1.5 or abs(v[0]-q[1])>.05 or abs(v[2]-q[9])>12
            print('R1','PASS' if not bad else 'FAIL','load within 0.05, torque within 12, timing within 1.5 degrees of the logged middle values at every point')
        else:
            O=dict(p.imap(job,LOG,1)); json.dump(O,open(sys.argv[1],'w')); known={n for s in json.load(open(P.DATA)).values() for n in s['moved']}
            T={}
            for k,o in O.items():
                for t,d in o.items(): T.setdefault(t,{})[k]=d
            say=lambda d:' / '.join('%s: %s'%(x,', '.join('%s %s'%(a,b if isinstance(b,str) else '%+.2f'%b) for a,b in v.items())) for x,v in d.items())
            for t in sorted(T,key=lambda t:-len(T[t])): print('%s%s (%d points)'%('* ' if t not in known else '',t,len(T[t]))); [print('      %-20s %s'%(k,say(d))) for k,d in T[t].items()]
