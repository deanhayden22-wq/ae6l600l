#!/usr/bin/env python3
"""Row 286: knock put into the whole program (byte [81BA], once per half turn): how fast FBKC, FLKC and IAM answer and come back, and where the learning lands."""
import itertools,os,struct,sys
from multiprocessing import Pool
sys.path[:0]=[os.path.dirname(os.path.abspath(__file__)),os.path.join(os.path.dirname(os.path.abspath(__file__)),'..')]
import defs,fast_emu as Q,whole_car as W,emu_editor_limits as M
def curve(rom):
    t=defs.load().get('MAF Sensor Scaling'); return list(t.axes[0].read(rom)),list(t.read(rom))
XY={}
def volts(name,g):
    if name not in XY: XY[name]=curve(M.ROMS[name])
    x,y=XY[name]; return next(x[i]+(x[i+1]-x[i])*(g-y[i])/(y[i+1]-y[i]) for i in range(len(x)-1) if y[i+1]>=g)
def state(name,rpm,load): return {'rpm':float(rpm),'speed':rpm/35.,'pedal':1.2+min(2.6,load*1.3),'map':min(1700.,100+load*640),'maf':volts(name,load*rpm/60)}
class Knock(W.Car):
    """Car with a knock list: half turns on which the detector's flag [81BA] is 1.  The cam zero position counts as learned ([36E8] = 1), as on a healthy car."""
    def __init__(s,name,rpm,load,iat=None):
        super().__init__(name,state(name,rpm,load)); s.name=name; s.knock=set(); s.half=0; s.hold(0x36E8,2,0x01FE)
        if iat is not None: s.hold(0x6364,4,struct.unpack('>I',struct.pack('>f',iat))[0])
        E=s.e
        def go(l,r4=None):
            if l is E.crank: s.half+=1; E.put(0x81BA,1,1 if s.half in s.knock else 0)
            Q.Fast.go(E,l,r4)
        E.go=go
    def hold(s,a,n,v): s.e.c.flen[a]=n; s.e.c.fval[a]=v; s.e.put(a,n,v)
    def at(s,rpm,load): s.state(state(s.name,rpm,load))
    def hits(s,n,gap=4): s.knock={s.half+1+gap*i for i in range(n)}
    def terms(s): return round(s.f(0x81F0),2),round(s.f(0x828C),2),round(s.f(0x3234),3)
    def grid(s): return {i:round(s.f(0x3248+8*i),2) for i in range(35) if s.f(0x3248+8*i)}
def follow(c,ms):
    t0=c.t; out=[(0,)+c.terms()]
    def each(cc,t):
        v=c.terms()
        if v!=out[-1][1:]: out.append((t-t0,)+v)
    c.drive(ms,each); return out
def one(k):
    name,rpm,load,n,ms=k; c=Knock(name,rpm,load); c.drive(6000); c.hits(n); o=follow(c,ms); return k,o,c.grid(),round(c.f(0x7E90),1),round(c.f(0x5C98),1)
def pull(iat):
    c=Knock('20.19e',3500,2.,iat); c.drive(6000); c.hits(3); c.drive(300); c.at(2500,.6); c.drive(5000); t0=c.t; first=out=None; use=[]
    for i in range(130):
        rpm=min(5700,2500+i*40); c.at(rpm,min(2.,.6+i*.09)); c.drive(50)
        if 3300<=rpm<=3700: use.append((c.b(0x7BE2),c.b(0x8234),round(c.f(0x828C),2)))
        if out is None and rpm>=4400: out=c.t-t0
        if first is None and i>8 and c.b(0x8234)==0: first=c.t-t0
    return iat,out,first,sorted(set(use)),c.grid()
def carry(load):
    c=Knock('20.19e',5900,load); c.drive(6000); c.hits(3); c.drive(300); a=c.terms(); c.at(6300,load); c.drive(2000); b=c.terms(); c.hits(5); c.drive(500); return load,a,b,c.terms()
def early(at):
    c=Knock('20.19e',3500,2.); c.drive(6000); c.at(2500,.6); c.drive(5000)
    for i in range(100):
        rpm=2500+i*40; c.at(rpm,min(2.4,.6+i*.09))
        if rpm==at: c.hits(3,2); low=[0.,0.]
        c.drive(50)
        if rpm>=at: low=[min(a,b) for a,b in zip(low,c.terms())]
    return at,low,c.grid()
def gaps(o,j): t=[b[0] for a,b in zip(o,o[1:]) if b[j]>a[j]]; return [b-a for a,b in zip(t,t[1:])]
if __name__=='__main__':
    ok=0; N=0
    def say(n,good,txt):
        global ok,N; N+=1; ok+=bool(good); print(n,'PASS' if good else 'FAIL',txt)
    R=('stock','20.19e'); RP=(2000,3500,5500)
    with Pool(8) as p:
        A=p.map_async(one,[('20.19e',r,l,1,4000) for r in RP for l in (1.2,2.)],1); B=p.map_async(one,[(n,r,l,3,1200) for n in R for r in (1500,2500,3500,4500,5500,5900,6200,6400,6650,6900) for l in (.6,.8,1.2,2.)],1)
        C=p.map_async(one,[('20.19e',3500,2.,30,4000)],1); D=p.map_async(pull,[5.,15.,30.],1); E=p.map_async(early,[3500,4300,5820],1); G=p.map_async(carry,[1.2,2.],1); A,B,C,D,E,G=[x.get() for x in (A,B,C,D,E,G)]
    f=[(k[1],gaps(o,1)) for k,o,*_ in A if k[2]==1.2]; say('K1',all(g and all(545<=x<=590 for x in g) for _,g in f) and all(o[1][1]==-1.4 and o[1][0]<20 for k,o,*_ in A if k[2]==1.2),f'FBKC: -1.4 at the next half turn, +0.35 every 560 ms (70 passes of 8 ms) at every engine speed {f}')
    f=[(k[1],gaps(o,2)) for k,o,*_ in A if k[2]==2.]; say('K2',all(g and all(710<=x<=740 for x in g) for _,g in f) and all(o[1][2]==-1.01 and o[1][0]<20 for k,o,*_ in A if k[2]==2.),f'FLKC: -1.01 at the next half turn, +0.25 every 720 ms (90 passes of 8 ms) {f}')
    T={}
    for k,o,*_ in B: T.setdefault(k[0],{}).setdefault(k[1],[]).append((min(x[1] for x in o),min(x[2] for x in o)))
    for n in R: print('  ',n,'lowest FBKC / FLKC after 3 knocks at load 0.6, 0.8, 1.2, 2.0'); [print('    ',r,' '.join('%6.2f/%6.2f'%x for x in v)) for r,v in T[n].items()]
    say('K3',all(x==(0,0) for r in (6200,6400,6650,6900) for x in T['20.19e'][r]) and all(v[0]==(0,0) and v[1]==(0,0) for v in T['20.19e'].values()) and min(T['stock'][6200][2])==-4.2 and all(x==(0,0) for x in T['stock'][6400]),'no new answer at 6200 rpm and more in 20.19e, at 6400 and more in stock; none under load 0.95 / 0.75')
    k,o,g,t,d=C[0]; print('  ',o[:14]); say('K4',[x[3] for x in o if x[3]<1][:4]==[.75,.5,.25,0.] and g,f'30 knocks in one second at 3500 rpm, load 2.0: grid afterwards {g}, timing {t}, wastegate duty {d}')
    say('K5',all(x[2]-x[1]>200 and (1,1) in {u[:2] for u in x[3]} for x in D) and D[0][2]-D[0][1]>1500 and D[2][2]-D[2][1]<800,f'pull through 1700 to 4400 rpm at 800 rpm/s: learning closed in the range, open again after it (air C, ms at 4400 rpm, ms open, ([7BE2], [8234], FLKC in use) near 3500 rpm, grid) {D}')
    say('K6',E[0][1][0]<-4 and E[0][1][1]==0 and not E[0][2] and E[2][1][1]<-3 and E[2][2],f'3 knocks in a pull at (rpm, lowest FBKC FLKC, grid) {E}')
    say('K7',all(x[1][:2]==x[2][:2]==x[3][:2] for x in G),f'a correction in place at 5900 rpm stays the same at 6300, five more knocks add nothing (load, 5900, 6300, after the knocks) {G}')
    print('ALL PASS' if ok==N else 'NOT ALL',ok)
