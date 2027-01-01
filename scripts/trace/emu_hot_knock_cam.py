#!/usr/bin/env python3
"""Row 370: 20.18 and 20.18a differ in the intake cam maps only.  The cam target [9244] and timing [7E90] of both, of stock, 20.19c and 20.19e, held warm at the speeds and loads of item 552; and where in 20.18's logs the hot knocks were: cam target of the map there.
Then the same for cool air, and the logs of 20.18a to 20.19e at the same spots.  Needs the raw logs."""
import csv,glob,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,tested_cells_in_logs as T,whole_car as W
from emu_knock_whole_program import volts
ROM=('stock','20.18','20.18a','20.19c','20.19e'); RPM=(1600,2000,2400,2800); LOAD=(.8,1.0,1.2); CAM='Intake Cam Advance Angle Non-Cruise (AVCS)'
ROOT=os.path.join(H,'..','..','rom')
for n in ('20.18','20.18a'): W.M.ROMS[n]=open(os.path.join(ROOT,'AE5L600L 20g rev %s.bin'%n),'rb').read()
t=defs.load().get(CAM); G={n:(t.x_axis.read(W.M.ROMS[n]),t.y_axis.read(W.M.ROMS[n]),t.read(W.M.ROMS[n])) for n in ROM}
def cam(n,l,r):
    X,Y,V=G[n]; i,f=T.ix(X,l); j,g=T.ix(Y,r); return (V[j][i]*(1-f)+V[j][i+1]*f)*(1-g)+(V[j+1][i]*(1-f)+V[j+1][i+1]*f)*g
def hold(k):
    n,rpm,l=k; c=W.Car(n,dict(rpm=float(rpm),speed=rpm/35.,pedal=2.2,map=650.,maf=volts(n,l*rpm/60)),force={0x6354:90.,0x6350:90.,0x6364:41.}); c.drive(9000); return k,c.f(0x9244),c.f(0x7E90),dict(c.e.bad)
def log(f):
    v=re.search(r'20\.1[89][a-e]?',f).group(); o={}; p=None; last=-9
    for r in csv.DictReader(open(f,errors='replace')):
        try: s,rpm,maf,fb,fl,iat=[float(r[k]) for k in('time','RPM','MAF','FBKC','FLKC','IAT')]
        except Exception: continue
        l=60*maf/rpm if rpm>500 else 0
        if p and 0<s-p[0]<.5 and .8<=l<1.2 and 1500<=rpm<3000:
            a=cam('20.18',l,rpm)-cam('20.18a',l,rpm); q=o.setdefault((v,'hot' if iat>=95 else 'cool','4 or more' if a>=4 else 'under 4'),[0.,0]); q[0]+=(s-p[0])/60
            if (fb<p[1]-.1 or fl<p[2]-.1) and s-last>1: q[1]+=1; last=s
        p=(s,fb,fl)
    return o
if __name__=='__main__':
    L=[f for f in glob.glob('/home/dean/personal/ae6l600l/logs/*20.1[89]*/**/log0*.csv',recursive=True)]
    with Pool(11) as p: a=p.map_async(log,L,1); R={z[0]:z[1:] for z in p.map(hold,[(n,r,l) for n in ROM for r in RPM for l in LOAD],1)}; O={}
    for o in a.get():
        for k,v in o.items(): q=O.setdefault(k,[0.,0]); q[0]+=v[0]; q[1]+=v[1]
    print('cam target / timing, warm, 106 F | rpm load |',*ROM)
    for r in RPM:
        for l in LOAD: print('   %d %.1f |'%(r,l),' | '.join('%4.1f / %4.1f'%R[n,r,l][:2] for n in ROM))
    X,Y,_=G['20.18']; print('map "%s", 20.18 then 20.18a, 20.19c, 20.19e, stock'%CAM); I=[i for i,x in enumerate(X) if .6<=x<=1.45]; print('   load',*['%.2f'%X[i] for i in I])
    for j,y in enumerate(Y):
        if 1400<=y<=3700: print('   %d'%y,' | '.join(' '.join('%4.1f'%G[n][2][j][i] for i in I) for n in('20.18','20.18a','20.19c','20.19e','stock')))
    print('logs, load 0.8 to 1.2, 1500 to 3000 rpm: rev, air (hot = 95 F up), cam taken out by 20.18a at that spot | minutes, knock events, a minute'); rate={}
    for k in sorted(O):
        if O[k][0]>.4: rate[k]=O[k][1]/O[k][0]; print('   %-6s %-4s %-9s | %5.1f, %3d, %.2f'%(*k,*O[k],rate[k]))
    ok=[]; A,B=W.M.ROMS['20.18'],W.M.ROMS['20.18a']; ad=set()
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    for n in('Cruise','Non-Cruise'): q=defs.load().get('Intake Cam Advance Angle %s (AVCS)'%n); ad|=set(range(q.address,q.address+q.n_cells*2))
    df=[i for i in range(0xFFB00) if A[i]!=B[i]]; say('V0',not any(r[2] for r in R.values()),'every function ran')
    say('V1',all(i in ad for i in df),'20.18 and 20.18a: %d bytes differ, all in the two intake cam maps'%len(df))
    d=[R['20.18',r,l][0]-R['20.18a',r,l][0] for r in RPM for l in LOAD]; e=[R['20.19e',r,l][0]-R['20.18a',r,l][0] for r in RPM for l in LOAD]; say('V2',max(d)>4,'cam target %.1f to %.1f degrees lower in 20.18a; 20.19e against 20.18a %+.1f to %+.1f'%(min(d),max(d),min(e),max(e)))
    say('V3',all(abs(R['20.18',r,l][1]-R['20.18a',r,l][1])<1.5 for r in RPM for l in LOAD),'timing nearly the same in both: at most %.1f apart'%max(abs(R['20.18',r,l][1]-R['20.18a',r,l][1]) for r in RPM for l in LOAD))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
