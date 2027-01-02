#!/usr/bin/env python3
"""Batch 65: the tables of ECUFlash in the situations emu_what_each_table_moves.py leaves out.  emu_what_tables_move_more.py SITUATION OUT.json   or   probe (prints the state of every situation)
cruisemaps: 5th gear, light pedal, the "Cruise" maps in use.  coldstart: start at 0 C, 12 s.  mild: start at 50 C, 8 s.  cold: driving with the coolant at 40 C.  knock: one knock, then five more, at 4400 rpm and load 1.8 (FLKC answers) and at 3500 and 1.2 (FBKC answers); 6 s each.
gear1, gear5: high load in 1st and 5th gear.  revlimit: 6600 to 6800 rpm and back.  topspeed: 215 to 245 km/h in 5th.  learning: closed loop at 28 g/s with an airflow sensor that reads 5 % low, 40 s, with the engine model of item 287 (only the fuel, airflow and sensor tables)."""
import json,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_what_each_table_moves as T,emu_undefined_levers_more as E,emu_tables_without_effect_again as A,emu_knock_whole_program as K,emu_idle_whole_program as I,emu_fuel_learning_maf as FL
W=E.W; WARM={0x6354:90.,0x6350:88.,0x4144:88.}; vol=lambda r,l:K.volts('20.19e',r/60*l); bare=D.OUT
def cruisemaps():
    c=W.Car('20.19e',dict(rpm=2400.,speed=80.,pedal=E.P.ped(6),map=430.,maf=vol(2400,.45)),gear=5,force=WARM); c.drive(9000); return [('cruise maps',c,None,1000)]
def coldstart(): c=E.RS.Start(start=0.); return [('start 0 C',c,lambda c,ms,each:c.run(ms,each),12000)]
def mild(): c=E.RS.Start(start=50.); return [('start 50 C',c,lambda c,ms,each:c.run(ms,each),8000)]
def cold():
    o=[]
    for r,l in((2400,.6),(3600,1.6)): c=K.Knock('20.19e',r,l); [c.hold(a,4,D.bits(40.)) for a in(0x6354,0x6350,0x4144)]; c.drive(9000); o.append(('%d/%.1f at 40 C'%(r,l),c,None,1000))
    return o
def knock():
    o=[]
    def go(c,ms,each): c.hits(1); c.drive(ms//2,each); c.hits(5); c.drive(ms-ms//2,each)
    for r,l in((4400,1.8),(3500,1.2)): c=K.Knock('20.19e',r,l); c.hold(0x6354,4,D.bits(90.)); c.drive(8000); o.append(('knock %d/%.1f'%(r,l),c,go,6000))
    return o
def gear(g,r,v):
    c=W.Car('20.19e',dict(K.state('20.19e',r,2.),speed=v,pedal=4.4),gear=g,force=WARM); c.drive(8000); return [('gear %d'%g,c,None,600)]
def gear1(): return gear(1,4600,42.)
def gear5(): return gear(5,4000,150.)
def sweep(n,g,f,ms):
    st=lambda m:dict(K.state('20.19e',*f(m)[:2]),speed=f(m)[2],pedal=4.4); NET=E.F.B.HEALTHY_NET; c=W.Car('20.19e',st(0),gear=g,force={**WARM,**NET}); [c.e.put(x,1,0) for x in NET]; c.drive(8000)   # with the network silent the ECU limits the pedal from about 5000 rpm
    def go(c,ms,each):
        t0=c.t
        def h(cc,t):
            if (t-t0)%10==0: cc.state(st(t-t0))
            each(cc,t)
        c.drive(ms,h)
    return [(n,c,go,ms)]
def revlimit(): return sweep('rev limit',2,lambda m:(6600+(200*m/600 if m<600 else 200-250*(m-600)/600),1.6,74.),1200)
def topspeed(): return sweep('top speed',5,lambda m:(5600+m*.25,1.8,215+m*.01),3000)
def learning():
    c=FL.Fuel('20.19e',2800,.6,.95); c.warm(); c.hold(0x6354,4,0); c.run(3000); return [('learning',c,lambda c,ms,each:c.run(ms,each),40000)]
SIT=('cruisemaps','coldstart','mild','cold','knock','gear1','gear5','revlimit','topspeed','learning')
EXTRA={'knock':(('FBKC',0x81F0,.1),('FLKC',0x828C,.1),('IAM',0x3234,.01)),'learning':(('AFC',0x76D4,.005),('AFL',0x7878,.005),('closed loop target',0x77C8,.003))}
def out(s): return bare+(('tip-in pulse',0x7C3C,1.),)+((('cranking pulse',0x72FC,10.),) if 'start' in s or s=='mild' else ())+EXTRA.get(s,())
def run(s):
    J={(n,k):f for n,t in T.tables().items() for k,f in A.edits(t).items() if k in('+10%','-10%') and (s!='learning' or any(w in t.category for w in('Fueling - AF','Closed Loop','CL/OL','Mass Airflow','Sensor Scal','Injectors')))}; o={}; D.OUT=out(s)
    for n,c,go,ms in globals()[s]():
        for (t,k),d in D.compare(c,J,ms,group=6,step=go).items():
            q=o.setdefault(t,{}).setdefault(k,{}); q.update({a:b for a,b in d.items() if a not in q or isinstance(b,str) or abs(b)>abs(q[a])} if not isinstance(q.get('stopped'),str) else {})
    return dict(tried=len(J),moved=o)
def probe(s):
    D.OUT=out(s); r=[]
    for n,c,go,ms in globals()[s]():
        z=D.trial(c,[],ms,go or (lambda c,ms,each:c.drive(ms,each))); r.append('%-16s start: w %.2f gear %d cut %02x | %s'%(n,c.f(0x90A8),c.b(0x5FC0),c.b(0x7D80),z if isinstance(z,str) else ', '.join('%s %.2f..%.2f'%(o[0],a,b) for o,a,b in zip(D.OUT,*z))))
    return '\n'.join(r)
if __name__=='__main__':
    if sys.argv[1]=='probe':
        with Pool(8) as p: [print(x) for x in p.imap(probe,SIT,1)]
    else: json.dump(run(sys.argv[1]),open(sys.argv[2],'w'))
