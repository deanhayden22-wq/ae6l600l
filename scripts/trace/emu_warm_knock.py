#!/usr/bin/env python3
"""Row 376: (1) checks on the log comparison of warm_knock_in_logs.py, with a Poisson chance for the warm group; (2) what the program does with air temperature in those cells: timing at 50, 70, 88 and 105 F at the same rpm and load, steady and rising.  Needs the raw logs."""
import glob,math,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import warm_knock_in_logs as L,whole_car as W
from emu_knock_whole_program import volts
P=((3000,1.3),(3000,1.6),(3000,2.2),(4000,1.9),(4000,2.2),(4000,2.5)); A=(50,70,88,105)
def hold(k):
    n,(r,l),a=k; c=W.Car(n,dict(rpm=float(r),speed=r/35.,pedal=3.,map=500+l*300,maf=volts(n,l*r/60)),force={0x6354:0.,0x6350:88.,0x6364:(a-32)/1.8,0x971C:0,0x9704:0}); c.drive(4000); return k,c.f(0x7E90),c.f(0x9244),dict(c.e.bad)
if __name__=='__main__':
    F=glob.glob('/home/dean/personal/ae6l600l/logs/*20.19*/**/log0*.csv',recursive=True)
    with Pool(11) as p: a=p.map_async(L.rd,F,1); R={z[0]:z[1:] for z in p.map(hold,[(n,q,t) for n in('20.19c','20.19e') for q in P for t in A],1)}; Z=a.get()
    print('timing at',*A,'F | 20.19c | 20.19e')
    for q in P: print('   %d %.1f |'%q,' | '.join(' '.join('%.1f'%R[n,q,t][0] for t in A) for n in('20.19c','20.19e')))
    T={}
    for *_,m,ev in Z:
        for k,(x,n,t) in m.items(): q=T.setdefault(k,[0.,0]); q[0]+=x; q[1]+=n
    def match(i,j):
        o=e=0.; v=0.
        for k,(x,n) in T.items():
            z=T.get((j,*k[1:]))
            if k[0]==i and z and min(x,z[0])>=.05: s=(n+z[1])*x/(x+z[0]); o+=n; e+=s; v+=(n+z[1])*x*z[0]/(x+z[0])**2
        return o,e,(o-e)/math.sqrt(v) if v else 0.
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('A0',not any(r[2] for r in R.values()),'every function ran')
    d=[R['20.19c',q,70][0]-R['20.19c',q,105][0] for q in P]; say('A1',all(.8<x<2. for x in d),'at the same rpm and load the program takes %.1f to %.1f degrees off from 70 to 105 F'%(min(d),max(d)))
    for i,j in((2,1),(2,0),(3,1)): print('   same cells, %d-%d F against %d-%d F: %d steps, %.1f if air made no difference, %.1f standard deviations'%(*L.BAND[i],*L.BAND[j],*match(i,j)))
    say('A2',abs(match(2,1)[2])<2 and abs(match(2,0)[2])<2.6,'warm against medium air: no difference that chance could not make')
    say('A3',sum(q[1] for k,q in T.items() if k[3])/sum(q[0] for k,q in T.items() if k[3])>2*sum(q[1] for k,q in T.items() if not k[3])/sum(q[0] for k,q in T.items() if not k[3]),'rising load: more than twice the steps a minute of steady load')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
