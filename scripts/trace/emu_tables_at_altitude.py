#!/usr/bin/env python3
"""Row 479: the tables of ECUFlash at altitude.  Outside pressure 690 and 600 mmHg (about 2600 and 6400 ft), the same boost over outside.  Every table a tenth up and down, as in item 662, at full load, during a pedal press and at light load.
emu_tables_at_altitude.py OUT.json : {pressure: {situation: {table: change}}};   emu_tables_at_altitude.py levels : what boost target, duty, timing and mixture are at each pressure"""
import json,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_what_each_table_moves as P,emu_what_tables_move_more as M,emu_tables_without_effect_again as A
K,W=M.K,M.W; PR=(745.,690.,600.); POINTS=((2400,.5,.0),(3200,1.6,8.),(4200,2.,12.),(5400,2.,12.))
def car(atm,r,l,psi,ped=None,name='20.19e'):
    f=atm/745.; st=dict(rpm=float(r),speed=r*.03,pedal=ped or (1.25 if l<.9 else 4.4),map=atm+psi*51.715 if psi else 430.*f,maf=K.volts(name,r/60*l*(f if psi==0 else (atm+psi*51.715)/(745+psi*51.715)))); c=W.Car(name,st,gear=4,force={**M.WARM,0x6898:atm,0x689C:atm}); c.drive(8000); return c
def level(k): n,a,(r,l,p)=k; c=car(a,r,l,p,name=n); return k,[round(c.f(x),2) for x in(0x5CA4,0x5C98,0x7E90,0x7310,0x8558,0x8CE0,0x9244,0x63F8)]
def job(atm,pt):
    c=car(atm,*pt); J={(n,k):f for n,t in P.tables().items() for k,f in A.edits(t).items() if k in('+10%','-10%')}; D.OUT=M.bare; o={}
    for (t,k),d in D.compare(c,J,600,group=6,workers=4).items(): o.setdefault(t,{})[k]=d
    return o
if __name__=='__main__':
    if sys.argv[1]=='levels':
        with Pool(8) as p: R=p.map(level,[(n,a,x) for n in('stock','20.19e') for x in POINTS for a in PR],1)
        print('file   rpm load boost | outside mmHg | boost target in psi over outside, duty, timing, mixture factor, torque request, plate, cam target, load')
        for (n,a,(r,l,p)),v in R: print('%-6s %5d %.1f %4.0f | %4d | %6.1f'%(n,r,l,p,a,v[0]/51.715),*v[1:])
    else:
        R={str(int(a)):{'%d/%.1f'%(q[0],q[1]):job(a,q) for q in POINTS} for a in PR}; json.dump(R,open(sys.argv[1],'w'))
        sea=json.load(open(P.DATA)); known={n for s in sea.values() for n in s['moved']}
        for a in('690','600'):
            new={}
            for q,o in R[a].items():
                for t,d in o.items():
                    if t not in R['745'][q]: new.setdefault(t,{})[q]=d
            print(a,'mmHg: tables that move something here and not at 745 mmHg in the same point:'); [print('   ','*' if t not in known else ' ',t,d) for t,d in new.items()]
