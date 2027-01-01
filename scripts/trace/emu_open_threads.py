#!/usr/bin/env python3
"""Row 362: the five "open threads" of docs/analysis-plan.md, in the whole program of 20.19e.  [7F48] (base map) and [8258] (knock advance) against logged timing [7E90] over a grid, cold, warm, with IAM at 1 and 0.5; what the exhaust estimate [79A4] does with their difference; whether the trip byte [79FC] changes fuel; the knock follower gains [80FC], [8100], [8104]; the fault log [2060]."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
def hold(k):
    rpm,load,ect,iat,iam=k; f={0x6350:ect,0x6354:ect,0x6364:iat}; f.update({0x3234:iam} if iam is not None else {})
    c=W.Car('20.19e',dict(rpm=rpm,speed=rpm/35.,pedal=2.6 if load>.6 else 1.15,map=min(1700.,150+load*550),maf=volts('20.19e',load*rpm/60)),force=f); c.drive(9000)
    return k,c.f(0x63F8),c.f(0x7F48),c.f(0x8258),c.f(0x7E90),c.f(0x79A4),c.b(0x79FC),c.f(0x80FC),c.f(0x8100),c.f(0x8104),c.b(0x2060),dict(c.e.bad)
def trip(k):
    """full pedal held, exhaust estimate forced under and over 930"""
    c=W.Car('20.19e',dict(rpm=4000.,speed=110.,pedal=4.2,map=1500.,maf=volts('20.19e',150.)),force={0x79A4:k}); c.drive(9000); return k,c.b(0x79FC),c.f(0x7310),c.f(0x798C),c.f(0x7E90),max(c.f(0x7D94+4*i) for i in range(4)),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    K=[(r,l,90.,25.,None) for r in(1600.,2400.,3200.,4800.) for l in(.5,1.,1.6,2.4)]+[(3200.,1.6,30.,25.,None),(3200.,1.6,90.,60.,None),(3200.,1.6,90.,25.,.5),(3200.,2.4,90.,25.,.5)]
    with Pool(11) as p: Z=p.map(job,[(hold,k) for k in K]+[(trip,x) for x in(500.,950.)],1)
    A=[z for n,z in Z if n=='hold']; T={z[0]:z[1:] for n,z in Z if n=='trip'}
    print('rpm, load, coolant C, air C, IAM (None = as it is) | load [63F8] | [7F48] | [8258] | timing [7E90] | [7F48] + [8258] - [7E90] | exhaust estimate [79A4], trip [79FC] | follower gains [80FC] [8100] [8104]')
    for k,l,a,b,t,x,y,g,h,i,n,_ in A: print('  ',*k,'| %.2f | %.2f | %.2f | %.2f | %+.2f | %.0f %d | %.4f %.3f %.3f'%(l,a,b,t,a+b-t,x,y,g,h,i))
    print('exhaust estimate forced | trip, command, enrichment, timing, widest pulse us'); [print('  ',k,*v[:5]) for k,v in T.items()]; ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('T0',not any(z[-1] for z in A) and not any(v[-1] for v in T.values()),'every function ran')
    G={z[0]:z for z in A}; b=G[3200.,1.6,90.,25.,None]; df=lambda z:z[2]+z[3]-z[4]
    say('T1',all(abs(G[3200.,1.6,c,a,None][2]-b[2])<.05 for c,a in((30.,25.),(90.,60.))) and all(abs(df(z)-df(b))<.05 for k,z in G.items() if k[1]>=1 and k[2:]==(90.,25.,None)),'[7F48] is the base map alone: cold coolant or hot air does not move it; warm, 25 C air, load 1.0 and up the rest is %.2f degrees at every point'%df(b))
    say('T2',all(abs(df(G[3200.,l,90.,25.,.5])-df(G[3200.,l,90.,25.,None])-.5*G[3200.,l,90.,25.,None][3])<.05 for l in(1.6,2.4)),'with IAM 0.5 the difference grows by half of [8258]; so it is map + full knock advance - timing: all timing held back, by knock, air or coolant')
    a,b=T[500.],T[950.]; say('T3',b[0]==1 and a[0]==0 and all(abs(x-y)<1e-3*max(1,abs(x)) for x,y in zip(a[1:5],b[1:5])),'trip on or off: same command, enrichment, timing and injector time')
    say('T4',all(z[7:10] and abs(z[7]-.0625)<1e-4 and abs(z[9]-.02)<1e-4 for z in A),'follower gains in steady running 0.0625 and 0.02, as in item 148')
    say('T5',not any(z[10] for z in A),'the fault log [2060] stays empty in %d runs'%len(A))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
