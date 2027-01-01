#!/usr/bin/env python3
"""Row 369: what "Primary Open Loop Fueling (KCA Alternate Mode)" costs in injector room.  Copies of 20.19e in memory with its cells from load 2.9 up at other mixtures, held at four engine speeds; the widest injector; and by the rule of item 519 (injector time goes with absolute pressure) the boost that would keep it where it is now.
Then the 20.19c/e logs: logged FFB against the map at the logged load and rpm, by time since the load passed 2.4.  Needs the raw logs.  Not a proposal."""
import csv,glob,os,statistics as st,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,tested_cells_in_logs as T,emu_boost_loop_whole_program as B,rom_checksum
M=B.W.M; NAME='Primary Open Loop Fueling (KCA Alternate Mode)'; D=defs.load(); t=D.get(NAME); AFR=(10.8,11.0,11.2,11.4,11.6); RPM=(5200,5600,6000,6400); ATM=14.4
def copy(a):
    r=bytearray(M.ROMS['20.19e']); nx=t.shape[1]; f={'uint8':'>B','uint16':'>H'}[t.scaling.storagetype]; w=struct.calcsize(f); V=t.read(M.ROMS['20.19e']); X=t.x_axis.read(r)
    for j,row in enumerate(V):
        for i,v in enumerate(row):
            if X[i]>=2.85 and v<12: struct.pack_into(f,r,t.address+(j*nx+i)*w,raw(a))
    return bytes(rom_checksum.fix(r))
def raw(a):
    """stored number whose displayed mixture is nearest to a"""
    f=t.scaling.toexpr; return min(range(1,256),key=lambda x:abs(eval(f,{'x':x,'__builtins__':{}})-a) if abs(eval(f,{'x':x,'__builtins__':{}}))<99 else 99)
for a in AFR: M.ROMS['m%.1f'%a]=copy(a)
def hold(k):
    a,rpm=k; n='m%.1f'%a; f={**B.HEALTHY_NET,0x6354:0.,0x6898:ATM*B.PSI,0x689C:ATM*B.PSI}; p=32.4
    c=B.W.Car(n,dict(rpm=float(rpm),pedal=4.4,map=p*B.PSI,maf=B.volts(n,min(430.,.095*p*rpm/60)),speed=rpm/50),gear=3,force=f); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(8000)
    return k,14.7/c.f(0x7310),max(c.f(0x7D94+4*i) for i in range(4))*rpm/1.2e6,c.f(0x63F8),c.f(0x7E90),c.f(0x5CA4)/B.PSI,dict(c.e.bad)
G={k:(t.x_axis.read(M.ROMS[k]),t.y_axis.read(M.ROMS[k]),t.read(M.ROMS[k])) for k in('20.19c','20.19e')}
def look(k,l,r):
    X,Y,V=G[k]; i,f=T.ix(X,l); j,g=T.ix(Y,r); q=lambda a,b:1/V[b][a]; return 1/((q(i,j)*(1-f)+q(i+1,j)*f)*(1-g)+(q(i,j+1)*(1-f)+q(i+1,j+1)*f)*g)
def log(f):
    k='20.19e' if '20.19e' in f else '20.19c'; t0=None; o={}
    for r in csv.DictReader(open(f,errors='replace')):
        try: s,rpm,maf,fb=[float(r[x]) for x in('time','RPM','MAF','FFB')]
        except Exception: continue
        l=60*maf/rpm if rpm>500 else 0
        if l<2.4: t0=None; continue
        t0=t0 or s; o.setdefault(min(4,int((s-t0)/.5)),[]).append(100*(look(k,l,rpm)/fb-1))
    return o
def ramp(x):
    """20.19e, 3rd gear: full pedal, boost rising by 9 psi a second to 18, then held; x: 1 as it is, 0 with [73B4] held at 0"""
    f={**B.HEALTHY_NET,0x6354:0.,0x6898:ATM*B.PSI,0x689C:ATM*B.PSI,**({} if x else {0x73B4:0.})}; c=B.W.Car('20.19e',dict(rpm=3200.,pedal=1.3,map=600.,maf=B.volts('20.19e',30.),speed=64.),gear=3,force=f); [c.e.put(a,1,0) for a in B.HEALTHY_NET]; c.drive(8000); o=[]
    for i in range(40):
        p=ATM+min(18.,i*.9); r=3200+27.5*i; c.state(dict(rpm=r,pedal=4.4,map=p*B.PSI,maf=B.volts('20.19e',.095*p*r/60),speed=r/50)); c.drive(100)
        if i%3==0: o.append((i/10,c.f(0x63F8),14.7/c.f(0x7310),c.f(0x73B4),14.7/(1+c.f(0x798C)),c.f(0x7B8C)))
    return o
if __name__=='__main__':
    L=glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)
    with Pool(11) as p: a=p.map_async(log,L,1); rr=p.map_async(ramp,(1,0),1); R={z[0]:z[1:] for z in p.map(hold,[(a,r) for a in AFR for r in RPM],1)}; O={}
    for o in a.get():
        for k,v in o.items(): O.setdefault(k,[]).extend(v)
    print('map from load 2.9 up | at rpm: mixture asked, widest injector %, boost that gives today\'s injector time, psi against 11.0')
    gain={}
    for x in AFR: print('   %.1f |'%x,' | '.join('%d: %.2f, %.1f %%, %+.2f'%(r,R[x,r][0],R[x,r][1],gain.setdefault((x,r),32.4*(R[11.0,r][1]/R[x,r][1]-1))) for r in RPM))
    print('load, timing, boost target the same:',sorted({tuple(round(q,1) for q in R[x,5600][2:5]) for x in AFR}))
    print('logs, load over 2.4: fuel over the map % (middle; 10 to 90 % of rows), by seconds since it passed 2.4'); q=lambda v,p:sorted(v)[int(len(v)*p)]
    for k in sorted(O): print('   %.1f s%s | %d rows | %+.1f (%+.1f to %+.1f)'%(k/2,' and later' if k==4 else '',len(O[k]),st.median(O[k]),q(O[k],.1),q(O[k],.9)))
    A,Z=rr.get(); print('boost rising for 2 s, then held: s | load | mixture asked, and with [73B4] at 0 | [73B4] | map enrichment alone as AFR | [7B8C]')
    for x,y in zip(A,Z): print('   %.1f | %.2f | %.2f %.2f | %.3f | %.2f | %.3f'%(x[0],x[1],x[2],y[2],x[3],x[4],x[5]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('X0',not any(r[5] for r in R.values()),'every function ran')
    per={r:(R[11.0,r][1]-R[11.6,r][1])/(R[11.6,r][0]-R[11.0,r][0])/10 for r in RPM}; say('X1',all(.7<v<1.1 for v in per.values()),'0.1 AFR leaner is %s %% points of injector time'%{r:round(v,2) for r,v in per.items()})
    say('X2',all(.15<gain[11.4,r]/(R[11.4,r][0]-R[11.0,r][0])/10<.45 for r in RPM),'and %s psi of boost'%{r:round(gain[11.4,r]/(R[11.4,r][0]-R[11.0,r][0])/10,2) for r in RPM})
    say('X3',st.median(O[1])>2 and abs(st.median(O[4]))<1,'the extra over the map is gone after 2 s')
    say('X4',min(x[2] for x in A if x[1]>2.8)<10.5 and min(y[2] for y in Z if y[1]>2.8)>10.95 and abs(A[-1][2]-11)<.1,'in the program the extra is [73B4]: %.2f at the top of the rise, %.2f without it'%(min(x[2] for x in A if x[1]>2.8),min(y[2] for y in Z if y[1]>2.8)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
