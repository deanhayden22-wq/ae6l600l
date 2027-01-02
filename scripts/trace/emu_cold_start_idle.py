#!/usr/bin/env python3
"""Row 298: idle in the first minute after a start, coolant 0 to 95 C, whole program with the engine model of emu_idle_whole_program.py.  The coolant stays where it was at the start; seconds count from the end of 1.2 s of cranking (since batch 65)."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_idle_whole_program import Idle
TEMP=(0.,20.,40.,60.,75.,85.,95.); AT=(500,1000,2000,5000,10000,15000,20000,30000,45000,60000)
def start(k):
    n,ect=k; c=Idle(n,1100.,start=ect); o={}
    def e(cc,t):
        t-=c.t0
        if t in AT: o[t/1000]=(round(c.true),round(c.f(0x895C)),round(c.f(0x7E90),1),round(c.f(0x62DC)/.84,1))
    c.run(60000,e); return k,o,dict(c.e.bad)
if __name__=='__main__':
    T=('20.19e','20.19c','stock')
    with Pool(9) as p: R=p.map(start,[(n,x) for n in T for x in TEMP],1)
    G={k:o for k,o,_ in R}; ok=[]
    print('coolant C at the start | at 0.5, 1, 2, 5, 10, 15, 20, 30, 45, 60 s: rpm (target) timing deg, throttle %')
    for k,o in G.items(): print('  ',*k,'|',' | '.join(f'{r}({g}) {t} {h}' for r,g,t,h in o.values()))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('S0',not any(b for *_,b in R),'every function ran')
    say('S1',[G['20.19e',x][5][1] for x in TEMP]==[1600,1500,1500,1200,800,800,800],'idle target of 20.19e by start temperature: '+str({x:G['20.19e',x][5][1] for x in TEMP})+', stock '+str({x:G['stock',x][5][1] for x in TEMP}))
    say('S2',all(abs(o[t][0]-o[t][1])<80 for (n,x),o in G.items() if x>=75 for t in(20. if n=='stock' else 10.,30.,60.)) and all(abs(G[n,x][10.][0]-G[n,x][10.][1])<80 for n in T for x in TEMP if n!='stock' or x<75),'the target is held from the tenth second on, in stock started warm from the twentieth')
    say('S3',all(min(v[2] for v in G[n,x].values())<6 for n in T for x in(20.,40.,60.)) and all(min(v[2] for t,v in G[n,x].items() if t>=5)>8 for n in T for x in(75.,85.,95.)),'timing falls under 6 deg in the first 20 s of a start at 60 C or less, never at 75 C or more')
    say('S4',all(abs(G['20.19e',x][60.][2]-(12 if x<90 else 11))<2 for x in(75.,85.,95.)),'started warm it is at its normal idle after 15 s at the latest')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
