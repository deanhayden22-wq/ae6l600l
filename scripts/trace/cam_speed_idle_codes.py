#!/usr/bin/env python3
"""Row 513: the codes the run of item 694 could not show.  Cam codes with cams that answer (model of emu_cam_whole_program.py); speed codes while coasting and standing with rising rpm; idle speed codes with rpm held 150 under and over the idle target.
Each record's bit is set as failing and kept (every_stored_code.py); no code comes by itself.  The speed cells are fed after the point where a speed code puts 10 km/h, so that part of P0500 cannot show here (items 300, 388).  20.19e.   cam_speed_idle_codes.py [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import every_stored_code as C,emu_cam_whole_program as CW
W=C.M.W; BASE=(C.M.K.W.M.ROMS if hasattr(C.M.K,'W') else W.M.ROMS)['20.19e']
def quiet():
    r=bytearray(BASE); C.ON.update({k:r[0x9A770+k] for k in range(C.N)}); r[0x9A770:0x9A770+C.N]=bytes(C.N); return bytes(r)
ROM=quiet(); REC=C.records(ROM); BY={}
for k,(cd,s,m,on) in REC.items(): BY.setdefault(C.name(cd),[]).append((s,m,on))
def setc(c,q):
    for s,m,on in BY.get(q,[]): C.setter(s,m)(c)
V=(('timing',0x7E90),('cam target',0x9244),('fuel factor',0x7310),('load',0x63F8),('duty',0x5C98),('plate',0x62DC),('FBKC',0x81F0),('speed used',0x65FC),('IAM',0x3234))
def val(c): return {n:round(c.f(a),2) for n,a in V}
CAM='none P0011 P0021 P0016 P0018 P0340 P0345 P2088 P2089 P2092 P2093'.split()
SPD='none P0500 U0122 U0140 P0506 P0507 P1560 P0700'.split()
def run(j):
    what,q=j
    if what[:3]=='cam':
        init=W.Car.__init__; W.Car.__init__=lambda s,n,st,**k:init(s,n,st,rom=ROM,**k)
        try: c=CW.Cam('20.19e',true=40.)
        finally: W.Car.__init__=init
        for a in(0x971B,0x971F,0x9709): c.e.c.flen[a]=0          # the model holds these code bytes at 0: let them go
        c.run(20000); c.go(*{'cam 2500 / 1.0':(2500,1.),'cam 3200 / 2.0':(3200,2.)}[what]); c.run(6000); setc(c,q); c.run(4000); return j,{**val(c),'cam angle':round(c.adv[0],1)}
    F={**C.M.WARM,0x653C:1.,0x6552:1}
    if what=='coasting': c=W.Car('20.19e',dict(rpm=2600,speed=70,pedal=.95,map=230,maf=1.4),rom=ROM,gear=4,force=F); c.drive(20000); setc(c,q); c.drive(4000); return j,{**val(c),'cut':c.b(0x7D80)}
    if what=='standing, rpm up':
        c=W.Car('20.19e',dict(rpm=2500,speed=0,pedal=3.,map=500,maf=2.),rom=ROM,gear=6,force={**F,0x65C0:1}); c.drive(20000); setc(c,q); c.drive(1000); r=[2500.]; cut=[None]
        def f(_,t):
            if t%10==0: r[0]=min(7200,r[0]+20); c.state(dict(rpm=r[0],speed=0,pedal=3.,map=500,maf=2.3))
            if cut[0] is None and c.b(0x7D80): cut[0]=round(r[0])
        c.drive(2600,f); return j,{'first cut at rpm':cut[0]}
    d=-150 if 'under' in what else 150
    c=W.Car('20.19e',dict(rpm=1000+d,speed=0,pedal=.95,map=260,maf=1.2),rom=ROM,gear=6,force=F); c.drive(20000); setc(c,q); c.drive(6000); return j,{**val(c),'idle target':round(c.f(0x895C))}
if __name__=='__main__':
    print({q:BY.get(q) for q in CAM+SPD if q!='none'})
    J=[(w,q) for w in('cam 2500 / 1.0','cam 3200 / 2.0') for q in CAM]+[(w,q) for w in('coasting','standing, rpm up','idle 150 under target','idle 150 over target') for q in SPD]; b={}
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for (w,q),r in p.imap(run,J,1):
            if q=='none': b=r; print('\n%s: %s'%(w,r))
            else: print('   %-6s %s'%(q,{n:(b[n],v) for n,v in r.items() if v!=b[n]} or 'no change'),flush=True)
