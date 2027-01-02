#!/usr/bin/env python3
"""Row 1713: the starts of item 1703 (less air past the plate: dirt, a blocked path), now with what the car has learned.  Engine model, 20.19e, neutral, codes of the test setup off.
Kept cells are written as in item 1702.  Three states for the same missing air:
  none   nothing learned (item 1703)      sudden  the air went between two drives: the quick part [3428] is at its cap of 0.6, floor air [345C] as before      full  the floor air has followed all of it
  warm   start at 90 C       cold  start at 20 C       learn  25 s of warm idle with the quick part at 0.6: does the count [346C] run, which the floor air needs at key-off
warm_start_learned_air.py warm|cold|learn [workers]"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import idle_high_code as Z, first_start_after_repair as F
def cells(air,state): return {'none':(0.,0.),'sudden':(min(.6,air),0.),'full':(0.,min(air,6.))}[state]
def start(k):
    cool,air,state=k; c=Z.Clean('20.19e',900.,start=cool,leak=-air); t0=c.t; F.kept(c,*cells(air,state)); R=[]
    c.run(25000-(c.t-t0),lambda cc,t:R.append(c.true)); i=R.index(max(R)); n=c.now(); low=min(R[i:])
    return k,round(max(R)),round(low),(i+R[i:].index(low))/1000,round(R[5000]),round(R[10000]),n['rpm'],n['thr'],round(c.f(0x8998),2),round(c.f(0x8A14)+c.f(0x345C),2),len(c.e.bad)
ok=[]
def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t,flush=True)
if __name__=='__main__':
    w=sys.argv[1]; n=int(sys.argv[2]) if len(sys.argv)>2 else 5
    J={'warm':[(90.,0.,'none')]+[(90.,a,s) for a in(2.,3.,4.) for s in('none','sudden','full')]+[(90.,6.,'full'),(90.,8.,'full')],
       'cold':[(20.,0.,'none')]+[(20.,a,s) for a in(3.,4.) for s in('none','sudden','full')],
       'learn':[(-x,1,0.,25) for x in(.5,.6,.7,.8,1.,2.)]}[w]
    with Pool(n) as p: R=p.map(F.learn if w=='learn' else start,J,1)
    say(w[0]+'0',not any(r[-1] for r in R),'every function ran')
    if w=='learn':
        print('air | (s, rpm, throttle, feedback [8998], quick [8A14], average [3464], count [346C])')
        for k,r,_ in R: print(k[0],'|',*r[-2:])
        sys.exit(not all(ok))
    print('coolant C, less air g/s, learned | highest | lowest after it, at s | 5 s | 10 s | 25 s | throttle % | feedback | learned in all')
    for r in R: print(*r[0],'|',r[1],'|',*r[2:4],'|',*r[4:7],'|',*r[7:10])
    Q={r[0]:r for r in R}; C=90. if w=='warm' else 20.; base=Q[C,0.,'none'][2]
    for a in sorted({k[1] for k in Q if k[2]=='sudden'}):
        v=[Q[C,a,s][2] for s in('none','sudden','full')]; say('%s%g'%(w[0],a),v[0]<=v[1]<=v[2] and base-v[2]<60,'%g g/s less: lowest %d, %d, %d rpm with nothing, 0.6 and all learned; nothing wrong: %d'%(a,*v,base))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
