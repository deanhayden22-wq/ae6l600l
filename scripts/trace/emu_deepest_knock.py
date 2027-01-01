#!/usr/bin/env python3
"""Row 335: the roll-on of 8-14 (20.19c, FBKC -4.20 at 3151 rpm) and the cruise of 12-9 (20.19e) fed to the whole program from the raw logs (not in the repo), with knocks put in on chosen half turns.
Which knocks give the logged FBKC row by row, and does the program hold and give back as logged?"""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_replay as R,fast_emu as Q
L='/home/dean/personal/ae6l600l/logs/'; EV={'8-14':('20.19c',L+'8-14 weekend 20.19c/log0005.csv',13650,14130,1730.36),'12-9':('20.19e',L+'12-9 20.19e/log0001.csv',51200,51440,2054.76)}
def rows(k):
    n,f,a,b,t=EV[k]; o=[]
    for r in R.load(f,a,b-a):
        if o and r['time']<=o[-1]['time']: continue
        r['mrp']=r['MAP']-r['ATM(psi)']; o.append(r)
    return n,o,t
def run(k):
    ev,name,hits=k; n,D,t0=rows(ev); X=R.Replay(n,D[0]); e=X.e; half=[0,None]; e.c.flen[0x36E8]=2; e.c.fval[0x36E8]=0x01FE; e.put(0x36E8,2,0x01FE)
    def go(l,r4=None):
        if l is e.crank:
            half[0]+=1; e.put(0x81BA,1,1 if half[1] is not None and half[0]-half[1] in hits else 0)
        Q.Fast.go(e,l,r4)
    e.go=go; o=[]; last=D[0]['time']
    for r in D:
        ms=max(10,round((r['time']-last)*100)*10); last=r['time']
        if r['time']>t0 and half[1] is None: half[1]=half[0]
        X.step(r,ms=ms)
        if r['time']>t0-.1: o.append((round(r['time']-t0,2),r['FBKC'],round(e.f(0x81F0),2),r['FLKC'],round(e.f(0x828C),2),e.b(0x8234),e.b(0x7BE2)))
    return ev,name,hits,o,dict(e.bad)
if __name__=='__main__':
    K=[('8-14','every 4th half turn (one cylinder)',(3,7,11)),('8-14','three in a row',(3,4,5)),('8-14','every 8th',(3,11,19)),('12-9','one, then two 4 apart',(3,56,60)),('12-9','one, then two in a row',(3,58,59))]
    with Pool(5) as p: Z=p.map(run,K,1)
    for ev,name,hits,o,bad in Z:
        print(ev,name,hits,bad); print('   s from the knock: logged FBKC / program FBKC, FLKC logged / program, learning held off [8234], [7BE2]'); l=None
        for x in o:
            if x[1:]!=l: print('    %.2f: %.2f / %.2f  %.2f / %.2f  %d %d'%x); l=x[1:]
    ok=[]; G={(e,h):o for e,_,h,o,_ in Z}
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    def at(o,t): return next(x for x in o if x[0]>=t)
    g=G['8-14',(3,7,11)]; say('P0',not any(x[4] for x in Z),'every function ran')
    say('P1',all(abs(at(g,t)[1]-at(g,t)[2])<.01 for t in(.04,.08,.12,.3,.6,.68)) and abs(at(G['8-14',(3,4,5)],.04)[2]+2.8)<.01 and abs(at(G['8-14',(3,11,19)],.12)[2]+2.8)<.01,'8-14: three knocks 4 half turns apart give the logged rows; 1 apart is too fast, 8 apart too slow')
    say('P2',all(x[4]==0 and x[3]==0 for x in g) and at(g,.1)[6]==1,'8-14: nothing is learned from it, in the log and in the program: [7BE2] = 1 held learning off')
    h=G['12-9',(3,56,60)]; say('P3',sum(abs(x[1]-x[2])<.01 for x in h)>=len(h)-1,'12-9: one knock and two more half a second later give every logged row but one, also the way back')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
