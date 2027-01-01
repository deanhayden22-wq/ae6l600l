#!/usr/bin/env python3
"""Row 354: what the program does around the December knocks.  1: timing at 3200 rpm, load 1.2, against intake air (4 to 30 C), 20.19c and 20.19e (cam 3 degrees apart).
2: load going up from 0.7 to 1.25 at 3200 rpm in 0.3, 1 and 3 s: mixture command and timing on the way, against the same load held; 20.19e and the open loop edge of item 494."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as E, emu_open_loop_edge_moved as O
O.M.ROMS['edge 1.06']=E.M.ROMS['edge 1.06']=O.rom(1)
AIR=(4.,12.,21.,30.); UP=(.3,1.,3.); LD=[.7+.05*i for i in range(12)]
def air(k):
    n,t=k; x=E.Knock(n,3200,1.2,t); x.drive(5000); return k,round(x.f(0x7E90),2),round(x.f(0x9244),1),dict(x.e.bad)
def held(k):
    n,l=k; x=E.Knock(n,3200,l,12.); x.drive(5000); return k,14.7/x.f(0x7310),x.f(0x7E90),x.f(0x63F8)
def rise(k):
    n,s=k; x=E.Knock(n,3200,.7,12.); x.drive(5000); t0=x.t; o=[]
    def f(a,t):
        u=(t-t0)/1000
        if t%20==0: x.at(3200,min(1.25,.7+.55*u/s)); o.append((u,a.f(0x63F8),14.7/a.f(0x7310),a.f(0x7E90),a.f(0x798C),14.7/a.f(0x7310)))
    x.drive(int(s*1000)+3000,f); return k,o,dict(x.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
def at(X,Y,v): i=max(0,min(len(X)-2,sum(x<=v for x in X)-1)); return Y[i]+(Y[i+1]-Y[i])*(v-X[i])/(X[i+1]-X[i])
if __name__=='__main__':
    N=('20.19e','edge 1.06')
    with Pool(8) as p: Z=p.map(job,[(air,(n,t)) for n in('20.19c','20.19e') for t in AIR]+[(held,(n,l)) for n in N for l in LD]+[(rise,(n,s)) for n in N for s in UP],1)
    A={k[0]:k[1:] for j,k in Z if j=='air'}; HE={n:sorted((z[3],z[1],z[2]) for j,z in Z if j=='held' and z[0][0]==n) for n in N}; R={z[0]:z[1:] for j,z in Z if j=='rise'}
    print('3200 rpm, load 1.2: timing, cam target at intake air',AIR,'C'); [print('  ',n,*['%.1f %.1f;'%A[n,t][:2] for t in AIR]) for n in('20.19c','20.19e')]
    print('load 0.70 to 1.25 held: mixture command'); [print('   %-10s'%n,' '.join('%.2f:%.1f'%h[:2] for h in HE[n])) for n in N]
    print('load rising from 0.7 to 1.25 | open loop begins at load | most over the held mixture command (AFR leaner), at load | seconds more than 0.3 AFR leaner than held | most timing over the held value'); D={}
    for (n,s),(o,b) in R.items():
        h=HE[n]; X,M_,T_=zip(*h); df=[(r[2]-at(X,M_,r[1]),r[1]) for r in o]; m=max(df); op=next((r[1] for r in o if r[4]>0),0); D[n,s]=(op,*m,sum(d[0]>.3 for d in df)*.02,max(r[3]-at(X,T_,r[1]) for r in o)); print('   %-10s %.1f s | %.2f | %.2f at %.2f | %.2f | %+.1f'%(n,s,*D[n,s]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('Z0',not any(z[-1] for j,z in Z if j in('air','rise')),'every function ran')
    say('Z1',all(abs(A['20.19c',t][0]-A['20.19e',t][0])<.1 for t in AIR) and A['20.19e',12.][1]-A['20.19c',12.][1]>2,'the cam edit does not move timing: the same within 0.1 degrees with the cam target %.1f degrees higher'%(A['20.19e',12.][1]-A['20.19c',12.][1]))
    g=A['20.19e',4.][0]-A['20.19e',30.][0]; say('Z2',g>.5,'cold air adds timing: %.1f degrees more at 4 C than at 30 C'%g)
    say('Z3',max(D['20.19e',s][1] for s in UP)<.4 and max(D['20.19e',s][2+2] for s in UP)<.2,'load rising in 0.3 to 3 s: neither the mixture command nor timing is behind its held value (at most %.2f AFR leaner, %.1f degrees more)'%(max(D['20.19e',s][1] for s in UP),max(D['20.19e',s][4] for s in UP)))
    c={n:at(*zip(*[(h[0],h[1]) for h in HE[n]]),.98) for n in N}; say('Z4',c['edge 1.06']-c['20.19e']>.8,'with the edge of item 494 the command at load 0.98 is %.1f in place of %.1f'%(c['edge 1.06'],c['20.19e']))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
