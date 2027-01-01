#!/usr/bin/env python3
"""Row 296: one defined table at a time moved up by 4 % of its values (whole table) in a copy of 20.19e; seven driving states in the whole program; which outputs move?
Airflow, pressure and engine speed are given, so what an edit does to the engine and back is not in here."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,defs,rom_checksum,emu_editor_limits as M
from emu_knock_whole_program import volts
D=defs.load(); N='20.19e'; UP=.04
FMT={'uint8':('B',0,255),'int8':('b',-128,127),'uint16':('>H',0,65535),'int16':('>h',-32768,32767),'float':('>f',None,None)}
def step(rom,t,k=UP):
    """displayed values x (1 + k), through the scaling; at least one raw step; a table of zeros gets one raw step up"""
    f,lo,hi=FMT[t.scaling.storagetype]; w=struct.calcsize(f); f=f if t.scaling.endian!='little' else f.replace('>','<'); a=t.address
    v=t.read(rom); flat=[]
    def walk(x): [walk(y) for y in x] if isinstance(x,(list,tuple)) else flat.append(x)
    walk(v); n=len(flat)
    for i in range(n):
        q=a+i*w; raw=struct.unpack(f,rom[q:q+w])[0]
        if lo is None: new=raw*(1+k) if raw else .01
        else:
            zero=eval(t.scaling.toexpr,{'__builtins__':{}},{'x':0.}); one=eval(t.scaling.toexpr,{'__builtins__':{}},{'x':1.})-zero
            y=zero+one*raw; d=abs(y)*k/abs(one); new=raw+max(1,round(d)); new=min(hi,max(lo,new))
        rom[q:q+w]=struct.pack(f,new)
ST=[('idle',800.,.26,.95,0.,250.,9000),('light cruise',2000.,.4,1.5,55.,380.,4000),('cruise',2800.,.75,1.8,90.,600.,5000),('full pedal 3000',3000.,1.9,4.4,60.,1500.,2500),('full pedal 5000',5000.,2.2,4.4,100.,1600.,2500),('overrun',3200.,.2,.95,85.,250.,2500),('idle again',800.,.26,.95,0.,250.,3000)]
OUT={'timing':(0x7E90,1,.05,'deg'),'boost target':(0x5CA8,1/51.71493,.05,'psi'),'duty':(0x5C98,1,.3,'%'),'throttle':(0x8CE0,1,.15,'deg'),'fuel':(0x7D94,1,None,'%'),'cam':(0x9244,1,.15,'deg'),'idle speed':(0x895C,1,5,'rpm'),'torque':(0x8558,1,2,''),'load':(0x63F8,1,None,'%')}
def run(name):
    rom=bytearray(M.ROMS[N]); 
    if name:
        t=D.get(name)
        try: step(rom,t)
        except Exception as x: return name,None,f'{type(x).__name__} {x}'
        if bytes(rom)==M.ROMS[N]: return name,None,'no byte changed'
        rom=rom_checksum.fix(rom)                                        # as the tuning software does on save; without it P0605 and no fuel (item 299)
    s0=ST[0]; st=lambda s: dict(rpm=s[1],pedal=s[3],speed=s[4],map=s[5],maf=volts(N,s[2]*s[1]/60))
    c=W.Car(N,st(s0),rom=bytes(rom),gear=3,force={0x6354:90.,0x971C:0,0x9704:0})
    for a,l,v in((0x36E8,2,0x01FE),(0x971C,1,0),(0x9704,1,0),(0x971B,1,0),(0x971F,1,0),(0x9709,1,0),(0x6552,1,1),(0x653C,4,struct.unpack('>I',struct.pack('>f',1.))[0])): c.e.c.flen[a]=l; c.e.c.fval[a]=v; c.e.put(a,l,v)
    o={}
    for s in ST:
        c.state(st(s)); t0=c.t; c.drive(s[6]); o[s[0]]={q:c.f(a)*k for q,(a,k,_,_) in OUT.items()}; o[s[0]]['cut']=c.b(0x7D80); o[s[0]]['codes']=sorted({x[1] for x in c.said(t0)}); o[s[0]]['closed loop']=c.b(0x7448)
    return name,o,dict(c.e.bad)
def diff(b,o):
    d={}
    for s in o:
        for q in o[s]:
            x,y=b[s][q],o[s][q]
            if q in OUT:
                lim=OUT[q][2]; e=y-x if lim else 100*(y/x-1) if x else 0.
                if abs(e)>(lim or .3): d.setdefault(q,{})[s]=round(e,2)
            elif x!=y: d.setdefault(q,{})[s]=(x,y)
    return d
def tables():
    a,b=M.ROMS[N],M.ROMS['stock']; o=[]
    for t in (D.tables.values() if isinstance(D.tables,dict) else D.tables):
        if t.name.startswith('(P'): continue
        try:
            if t.read(a)!=t.read(b): o.append(t.name)
        except Exception: pass
    return o
if __name__=='__main__':
    T=tables(); print(len(T),'tables changed against stock (code switches left out)')
    with Pool(10) as p: R=p.map(run,[None]+T,1)
    b=R[0][1]
    for s in b: print('base',s,{q:round(v,2) if isinstance(v,float) else v for q,v in b[s].items()})
    X={n:(x if o is None else diff(b,o)) for n,o,x in R[1:]}; quiet=[n for n,d in X.items() if not d or isinstance(d,str)]
    print('table | output: change by state'); 
    for n,d in X.items():
        if n not in quiet: print(' ',n,'|','; '.join(f"{q}: "+', '.join(f'{a} {v}' if isinstance(v,tuple) else f'{a} {v:+g}' for a,v in w.items()) for q,w in d.items()))
    print('no output moves in these states:',', '.join(quiet))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('E0',not any(x for n,o,x in R if o is not None),'every function ran')
    say('E1',not any('codes' in d or 'cut' in d for d in X.values() if isinstance(d,dict)),'no 4 % edit brings a code or a fuel cut in these states')
    say('E2',b['cruise']['closed loop']==1 and b['full pedal 3000']['closed loop']==0,'the drive has closed loop at cruise and open loop at full pedal')
    many={n:sorted(d) for n,d in X.items() if isinstance(d,dict) and len(d)>1}; print('  tables that move more than one output:',many)
    say('E3',len(X['MAF Sensor Scaling'])==max(len(d) for d in X.values() if isinstance(d,dict)),'"MAF Sensor Scaling" moves the most outputs')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
