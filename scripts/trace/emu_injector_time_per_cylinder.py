#!/usr/bin/env python3
"""Row 327: injector time of each cylinder at full pedal near 100 % open, in the whole program with given speed and load; and the four "Per Injector Pulse Width Compensation" tables it comes from.  About 1 minute."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,whole_car as W
from emu_cold_engine_pull import st
RPM=(4000,5000,5400,5600,5800,6000,6300,6600); LOAD=(2.0,2.4,2.6,2.8,3.0,3.2,3.4,3.6); N='20.19e'; C='ABCD'
D=defs.load()
def table(c,ms,rpm):
    """percent at (ms, rpm), linear between the cells, held at the edges"""
    t=D.get('Per Injector Pulse Width Compensation '+c); r=M.ROMS[N]; X=t.x_axis.read(r); Y=t.y_axis.read(r); V=t.read(r)
    def at(A,v):
        v=min(max(v,A[0]),A[-1]); i=max(i for i in range(len(A)-1) if A[i]<=v); return i,(v-A[i])/(A[i+1]-A[i])
    (i,a),(j,b)=at(X,ms),at(Y,rpm); return (V[j][i]*(1-a)+V[j][i+1]*a)*(1-b)+(V[j+1][i]*(1-a)+V[j+1][i+1]*a)*b
def ask(rpm):
    s=lambda l:st(N,rpm,l,4.4,rpm/50); c=W.Car(N,s(1.8),gear=3,force={0x6354:90.,0x971C:0,0x9704:0}); [c.e.put(a,1,0) for a in(0x971C,0x9704)]; c.drive(45000); o={}
    for l in LOAD: c.state(s(l)); c.drive(900); o[l]=(c.f(0x63F8),c.f(0x7324)/1000,[c.f(0x7D94+4*i) for i in range(4)],c.e.raw(0x4280,4)/4,14.7/c.f(0x7310),c.b(0x7D80)&15)
    return rpm,o,dict(c.e.bad)
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(ask,RPM,1)
    G={k:o for k,o,_ in Z}; ok=[]; full={}
    print('20.19e, rpm | load, time on the table axis ms, commanded AFR: % open cylinder 1 2 3 4 | table A B C D %')
    for k in G:
        P={l:[100*(w+x[3])/(1.2e8/k) for w in x[2]] for l,x in G[k].items()}
        for l in LOAD[1:]: x=G[k][l]; print('  ',k,'| %.2f %.1f %.1f:'%(x[0],x[1],x[4]),*['%.1f'%v for v in P[l]],'|',*['%.1f'%table(c,x[1],k) for c in C])
        full[k]=[next((round(G[k][a][0]+(G[k][b][0]-G[k][a][0])*(100-P[a][i])/(P[b][i]-P[a][i]),2) for a,b in zip(LOAD,LOAD[1:]) if P[a][i]<100<=P[b][i]),None) for i in range(4)]
    print('load at which each cylinder is 100 % open'); [print('  ',k,*v) for k,v in full.items()]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('P0',not any(b for *_,b in Z) and not any(x[5] for o in G.values() for x in o.values()),'every function ran, no fuel cut')
    e=max(abs(x[2][i]/x[2][0]-(1+table(C[i],x[1],k)/100)/(1+table('A',x[1],k)/100)) for k in G for x in G[k].values() for i in range(4))
    say('P1',e<.004,'cylinder 1, 2, 3, 4 = table A, B, C, D: the ratios agree within %.4f'%e)
    say('P2',all(v[0]-min(v[1:])>.05 for k,v in full.items() if None not in v) and sum(None not in v for v in full.values())>=4,'cylinders 2 to 4 reach 100 % at a lower load than cylinder 1, the logged one')
    a=[D.get('Per Injector Pulse Width Compensation '+c) for c in C]; say('P3',all(M.ROMS[n][t.address:t.address+t.byte_length]==M.ROMS['stock'][t.address:t.address+t.byte_length] for n in('20.19c','20.19e') for t in a),'the four tables are the stock ones in 20.19c and 20.19e')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
