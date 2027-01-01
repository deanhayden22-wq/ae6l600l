#!/usr/bin/env python3
"""Row 421: 20.19g takes the cam back at 1600 to 2200 rpm only, so at load 1.0 to 1.3 the cam target rises again between the 2200 and 2500 rpm rows.  Does that step show in timing, fuel or a cam code in a pull?
Whole program with the cam model of emu_cam_whole_program.py (valve duty moves the cam, the cam angle goes back in).  20.19f, 20.19g of pull request 72 and, if its branch is there, the rebuilt 20.19g of pull request 75.  Each file gets the sensor voltage that means the same airflow in its own curve (20.19g's curve is 2 % lower at 2.83 V).  Airflow is an input: what the cam does to cylinder filling is not in here (logs: item 611)."""
import hashlib,os,subprocess,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_cam_whole_program as P
from emu_knock_whole_program import state
M=P.W.M; R_=os.path.join(H,'..','..'); D={t.address:t for t in defs.load().tables}; CAM=(0xDA96C,0xDAC34)
def show(ref,sha):
    p=subprocess.run(['git','show',ref+':rom/AE5L600L 20g rev 20.19g.bin'],cwd=H,capture_output=True); return p.stdout if not p.returncode and hashlib.sha256(p.stdout).hexdigest().startswith(sha) else None
for n,r in(('f',open(R_+'/rom/AE5L600L 20g rev 20.19f.bin','rb').read()),('g',show('a78722c','3e6ba689')),('g rebuilt',show('a21d01e','abdea718'))):
    if r: M.ROMS['20.19'+n]=r
N=[n for n in('20.19f','20.19g','20.19g rebuilt') if n in M.ROMS]
GEAR={1:1900.,2:1150.,3:550.,4:300.,5:190.}          # rpm per second, full pedal (items 358, 366: 2nd, 4th by ratio; 1st, 5th a guess on the fast and slow side)
def pull(k):
    n,g,load,V=k; c=P.Cam(n,VMAX=V); c.run(13000); st=lambda r:c.state({**state(n,r,load),'speed':r/35.}); st(1900.); c.run(3000); t0=c.t; L=[]
    def f(cc,t):
        if (t-t0)%20==0: st(min(3100.,1900+GEAR[g]*(t-t0)/1000)); L.append((c.rpm,c.f(0x9244),c.adv[0],c.f(0x91C4),c.b(0x9128),c.f(0x7E90),c.f(0x7D94),c.f(0x63F8)))
    c.run(int(1200/GEAR[g]*1000),f); return k,L,sorted({x[1] for x in c.said(t0)}),dict(c.e.bad)
def steady(k):
    n,r,l=k; c=P.Cam(n); c.run(12000); c.go(r,l); c.run(3000); x=c.now(); return k,x['target'],x['true'],x['latch'],dict(c.e.bad)
if __name__=='__main__':
    A=[(n,g,l,V) for n in N[:2] for g in GEAR for l in(1.1,1.2) for V in((150.,20.) if g<3 else (150.,))]+[(n,g,1.1,150.) for n in N[2:] for g in GEAR]; B=[(n,float(r),1.1) for n in N for r in(2200,2300,2400,2500,2600)]
    with Pool(11) as p: q=p.map_async(steady,B,1); R={z[0]:z[1:] for z in p.map(pull,A,1)}; S={z[0]:z[1:] for z in q.get()}
    for n in N: t=D[CAM[0]]; X,Y,Z=t.x_axis.read(M.ROMS[n]),t.y_axis.read(M.ROMS[n]),t.read(M.ROMS[n]); print(n,'cam map, load',*['%.1f'%x for x in X if .9<=x<=1.45]); [print('   %d |'%y,*['%.2f'%v for x,v in zip(X,row) if .9<=x<=1.45]) for y,row in zip(Y,Z) if 1500<y<3100]
    print('steady, load 1.1: target / cam |',' | '.join(n+': '+' '.join('%d %.1f/%.1f'%(r,*S[n,float(r),1.1][:2]) for r in(2200,2300,2400,2500,2600)) for n in N))
    print('pull 1900 to 3100 rpm: gear, load, cam speed limit | '+' | '.join(n+': target lowest > highest, most behind, duty highest, latch' for n in N[:2])+' | largest difference in timing, injector time %, load'); m={}
    for g in GEAR:
        for l in(1.1,1.2):
            for V in((150.,20.) if g<3 else (150.,)):
                a,b=R['20.19f',g,l,V][0],R['20.19g',g,l,V][0]; s=lambda L:(min(x[1] for x in L),max(x[1] for x in L),max(x[1]-x[2] for x in L),max(x[3] for x in L),max(x[4] for x in L)); d=(max(abs(x[5]-y[5]) for x,y in zip(a,b)),max(abs(y[6]/x[6]-1)*100 for x,y in zip(a,b)),max(abs(x[7]-y[7]) for x,y in zip(a,b))); m[g,l,V]=s(a),s(b),d
                print('   %d %.1f %3d | %.1f > %.1f, %.1f, %.0f, %d | %.1f > %.1f, %.1f, %.0f, %d | %.3f %.3f %.4f'%(g,l,V,*s(a),*s(b),*d))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('C0',not any(x[-1] for x in list(R.values())+list(S.values())),'every function ran')
    say('C1',all(v[2][0]<.05 and v[2][1]<.1 and v[2][2]<.001 for v in m.values()),'timing, injector time and load are those of 20.19f all the way')
    say('C2',all(v[1][2]<2.56 and v[1][4]==0 for v in m.values()) and not any(x[1] for k,x in R.items()),'the cam is never short by the 2.56 degrees that start the watch of item 140, no latch, no code')
    say('C3',len(N)<3 or all(max(abs(x[1]-y[1]) for x,y in zip(R[N[1],g,1.1,150.][0],R[N[2],g,1.1,150.][0]))<.01 for g in GEAR),'the rebuilt 20.19g has the same cam target' if len(N)>2 else 'rebuilt 20.19g not available here')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
