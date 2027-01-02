#!/usr/bin/env python3
"""Row 438: knock put in where 20.19g has more timing than 20.19f: what comes off, where it is learned, how long it lasts.  Whole program of emu_knock_whole_program.py.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K,files_19g
files_19g.put(K.M.ROMS); P_=((4200,1.5),(4200,1.8),(4800,1.5),(4800,1.8))
def one(k):
    n,r,l,gap=k; c=K.Knock(n,r,l); c.hold(0x6354,4,0x42B40000); c.drive(8000); top=c.f(0x7E90); t0=c.t; low=[99.,0.,0.]; cells={}
    def f(cc,t):
        fb,fl,_=cc.terms(); low[:]=[min(low[0],cc.f(0x7E90)),min(low[1],fb),min(low[2],fl)]
        if t%40==0:
            for i,v in cc.grid().items(): cells[i]=min(v,cells.get(i,0.))
    if gap:
        while c.t-t0<12000: m=c.t; c.hits(1); c.drive(max(1,gap-(c.t-m)),f)
        back=None
    else:
        c.hits(1); back=None
        while c.t-t0<6000 and back is None:
            c.drive(50,f)
            if c.t-t0>300 and abs(c.f(0x7E90)-top)<.05: back=(c.t-t0)/1000
    return k,top,low,back,dict(cells),c.terms(),dict(c.e.bad)
if __name__=='__main__':
    J=[('20.19g',r,l,g) for r,l in P_ for g in(0,1000,3000)]+[('20.19f',r,l,0) for r,l in P_[:2]]
    with Pool(9) as p: R={z[0]:z[1:] for z in p.map(one,J,1)}
    print('file, rpm, load | knock | timing before, lowest | lowest FBKC, FLKC | timing back after | learned cells, lowest | FBKC, FLKC, IAM at the end')
    for k,(top,low,back,cells,t,_) in R.items(): print('   %s %d %.1f | %s | %.1f %.1f | %.2f %.2f | %s | %s | %s'%(*k[:3],'one' if not k[3] else 'every %d s'%(k[3]//1000),top,low[0],low[1],low[2],'%.1f s'%back if back else '-',cells,t))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('B0',not any(z[-1] for z in R.values()),'every function ran'); one_=[R[k] for k in R if not k[3]]; say('B1',all(min(z[1][1],z[1][2])<-.9 for z in one_),'one knock takes at least 0.9 degrees off everywhere'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
