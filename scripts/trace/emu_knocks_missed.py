#!/usr/bin/env python3
"""Row 346: every logged row with the knock flag at 1 at load 0.9 and more (20.19c / 20.19e raw logs, not in the repo), fed to the whole program with one knock put in at that row.
Does the program lower timing in the same cases in which the car did?"""
import os,sys
from collections import Counter
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_replay as R,fast_emu as Q,knock_flag_in_logs as K
def run(k):
    f,no,t,stepped=k; n='20.19e' if '20.19e' in f else '20.19c'; D=[]
    for r in R.load(f,max(0,no-150),190):
        if D and r['time']<=D[-1]['time']: continue
        r['mrp']=r['MAP']-r['ATM(psi)']; D.append(r)
    X=R.Replay(n,D[0],warm=8000); e=X.e; e.c.flen[0x36E8]=2; e.c.fval[0x36E8]=0x01FE; e.put(0x36E8,2,0x01FE); hit=[None]; h=[0]
    def go(l,r4=None):
        if l is e.crank: h[0]+=1; e.put(0x81BA,1,1 if h[0]==hit[0] else 0)
        Q.Fast.go(e,l,r4)
    e.go=go; last=D[0]['time']; low=0.; b=(0.,0.); g=None
    for r in D:
        ms=min(400,max(10,round((r['time']-last)*100)*10)); last=r['time']; here=abs(r['time']-t)<.006
        if here: b=(e.f(0x81F0),e.f(0x828C)); hit[0]=h[0]+1
        X.step(r,ms=ms)
        if here: g=(round(r['RPM']),round(60*r['MAF']/r['RPM'],2),round(e.f(0x63F8),2),round(e.f(0x81F8),2),e.b(0x8234),e.b(0x824B),e.b(0x824C),e.b(0x7BE2),e.b(0x829E),e.b(0x822C),e.b(0x79C8))
        if r['time']>=t-.006: low=min(low,e.f(0x81F0)-b[0],e.f(0x828C)-b[1])
        if r['time']>t+.3: break
    return os.path.basename(os.path.dirname(f))[:6],os.path.basename(f)[:7],t,stepped,int(low<-.9),round(low,2),g,dict(e.bad)
if __name__=='__main__':
    with Pool(9) as p: Z=p.map(run,K.spots(),1)
    print('log, s, car stepped?, program stepped?, lowest change | rpm, MAF load, [63F8], load rise [81F8], [8234], FBKC window [824B] [824C], [7BE2], [829E], [822C], [79C8]')
    for z in sorted(Z,key=lambda z:(z[3],z[4])): print('  ',*z[:6],'|',*(z[6] or ()),z[7] or '')
    print(Counter((z[3],z[4]) for z in Z))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    C=Counter((z[3],z[4]) for z in Z); A=[z for z in Z if not z[3]]; B=[z for z in Z if z[3]]
    say('M0',not any(z[7] for z in Z),'every function ran')
    say('M1',C[0,0]==len(A) and C[1,1]>=len(B)-1,'a knock on the flagged row lowers timing in the program where it did in the car: %d of %d, and not where it did not: %d of %d'%(C[1,1],len(B),C[0,0],len(A)))
    say('M2',sum(z[6][2]<1 for z in A)>=len(A)-5 and sum(z[6][2]>=.95 for z in B)==len(B),'the difference is the ECU load [63F8]: under 1.0 in %d of %d without a step (highest %.2f), %.2f and more in all with one'%(sum(z[6][2]<1 for z in A),len(A),max(z[6][2] for z in A),min(z[6][2] for z in B)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
