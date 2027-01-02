#!/usr/bin/env python3
"""Row 488: do the two checks before a flash notice a bad edit?  Eight files are made in a temporary folder from 20.19e, each with one mistake (checksums put right), and given to scripts/check_tune.py and scripts/compare_on_engine.py.  Nothing in rom/ is touched.
For each: what check_tune says that it does not say about 20.19e itself, and how many of the 132 steady points and two situations move."""
import os,struct,subprocess,sys,tempfile
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[os.path.join(H,'..'),H]
import compare_on_engine as X,defs,desc_types as DT,rom_checksum as RC
D=defs.load(); BASE=X.rom('20.19e'); FM={'float':('>f',4),'uint16':('>H',2),'uint8':('>B',1),'int8':('>b',1),'int16':('>h',2)}
def cells(r,n,f,pick=lambda x,y:True):
    """change raw cells of table n: f(raw) where pick(x, y) in shown axis units"""
    t=D.get(n); w=t.byte_length//t.n_cells; fm={4:'>f',2:'>H',1:'>B'}[w]; X_=[a.read(BASE) for a in t.axes]; nx=len(X_[0]); k=0
    for i in range(t.n_cells):
        x=X_[0][i%nx]; y=X_[1][i//nx] if len(X_)>1 else 0
        if pick(x,y): a=t.address+w*i; v=f(struct.unpack_from(fm,r,a)[0]); v=v if w==4 else max(0,min(256**w-1,round(v))); struct.pack_into(fm,r,a,v); k+=1
    assert k,n
Z=lambda x,y:.9<=x<=1.95 and 3000<=y<=4400
def m1(r): cells(r,'Base Timing Primary Non-Cruise',lambda v:v+6,Z)
def m2(r): [cells(r,'Base Timing %s Cruise%s'%(a,b),lambda v:v+6,Z) for a,b in(('Primary',''),('Reference',' (AVCS related)'))]
def m3(r): cells(r,'Injector Flow Scaling',lambda v:v*1.05)
def m4(r): a=struct.unpack_from('>I',r,0xAB6C4+(12 if DT.is_2d(bytes(r),0xAB6C4) else 8))[0]; r[a:a+8]=bytes(min(255,x+40) for x in r[a:a+8])
def m5(r): cells(r,'Target Boost_',lambda v:v*1.06,lambda x,y:x>=300)
def m6(r): cells(r,'Throttle Tip-in Enrichment A',lambda v:v*1.2)
def m7(r): cells(r,'Requested Torque (Accelerator Pedal) SI-DRIVE Sport',lambda v:v*.6,lambda x,y:16<x<17 and 2700<y<3300)
def m8(r): cells(r,'Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)',lambda v:v*.5,lambda x,y:.45<x<.55)
M=(('base timing +2 degrees, twin forgotten',m1),('timing edit in the Cruise pair only',m2),('injector scaling 5 % off',m3),('a table of the torque self-test',m4),('boost target 6 % up at high request',m5),('a dead tip-in table',m6),('a dent in the pedal map at 16.5 % pedal',m7),('a dent in the plate map at ratio 0.5',m8))
def tune(p):
    t=subprocess.run([sys.executable,os.path.join(H,'..','check_tune.py'),p,os.path.join(H,'..','..','rom','AE5L600L 20g rev 20.19e.bin')],capture_output=True,text=True); return [l for l in t.stdout.splitlines() if l[:4] in('TRAP','LOOK')]
def go(k):
    kind,p,x=k
    if kind=='p': r=X.steady(('20.19e',p,*x))[1]; return k,r
    return k,{n:v.get('ALL',{}) for n,v in X.one((x,'20.19e',p))[1]}
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp,Pool(int(sys.argv[1]) if len(sys.argv)>1 else 9,maxtasksperchild=40) as pool:
        F=[]
        for i,(n,f) in enumerate(M): r=bytearray(BASE); f(r); r=RC.fix(bytes(r)); p=os.path.join(tmp,'m%d.bin'%i); open(p,'wb').write(r); assert not RC.check(r)[0]; F.append(p)
        p=os.path.join(tmp,'same.bin'); open(p,'wb').write(BASE); same=set(tune(p)); J=[('p',p,g) for p in F for g in X.GRID]+[('s',p,s) for p in F for s in('press','pull')]; R=pool.map(go,J,1); miss=[]
        for p,(n,_) in zip(F,M):
            new=[l for l in tune(p) if l not in same]; m=[(k[2],r) for k,r in R if k[1]==p and k[0]=='p' and r]; s=[(a,b) for k,r in R if k[1]==p and k[0]=='s' for a,b in r.items() if b]; big={}
            for g,r in m:
                for q,v in r.items():
                    if isinstance(v,(int,float)) and abs(v)>abs(big.get(q,(0,))[0]): big[q]=(v,g)
            print('\n%s'%n); print('   check_tune: %s'%('; '.join(l[:150] for l in new) or 'nothing new')); print('   on the engine: %d of %d steady points%s; %s'%(len(m),len(X.GRID),' ('+', '.join('%s %+.2f at %d/%.1f'%(q,v,*g) for q,(v,g) in big.items())+')' if big else '','; '.join(a+': '+', '.join('%s %s'%(q,v if isinstance(v,str) else '%+.2f'%v) for q,v in b.items()) for a,b in s) or 'pedal press and full pull the same'))
            if not new and not m and not s: miss.append(n)
        print('\nnoticed by neither:',miss or 'none')
