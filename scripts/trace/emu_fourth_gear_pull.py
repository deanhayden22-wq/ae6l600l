#!/usr/bin/env python3
"""Row 366: the test pull of item 545 in 4th gear beside 3rd: same file (20.19e), same turbo model.  Which changed cells does 4th use that 3rd does not, and what should the log show?  4th gear acceleration from the gear ratio (inferred)."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_pull_that_tests_19e as P
N=P.NAME
if __name__=='__main__':
    K=[(g,2500,h) for g in(3,4) for h in(0,3,-3)]+[(4,2000,0)]
    with Pool(7) as p: R={z[0]:z[1:] for z in p.map(P.pull,K,1)}
    U=lambda k,e:P.used(R[k][0],e); ok=[]
    for e in(5200,6000,6600):
        a,b=U((3,2500,0),e),U((4,2500,0),e); print('to %d rpm'%e)
        for n in N:
            X,Y=P.TAB[n][1][0]; f=lambda s:', '.join('%d rpm/%d'%(Y[j],X[i]) for j,i in sorted(s)) or 'none'
            print('   %-10s both %d | only 4th: %s | only 3rd: %s'%(N[n],len(a[n]&b[n]),f(b[n]-a[n]),f(a[n]-b[n])))
    g=lambda L,r:next(x for x in L if x[0]>=r)
    print('4th from 2500 rpm, what the log should show | rpm: target psi | boost with a weak, middle, strong turbo | duty % strong to weak | timing (3rd) | mixture asked | injectors open %, widest | torque request (3rd)')
    a,hi,lo=(R[4,2500,h][0] for h in(0,3,-3)); t=R[3,2500,0][0]; D=[]
    for r in range(2800,6601,400):
        q=[g(L,r) for L in(lo,a,hi)]; z=g(t,r); D.append((r,q[1],z)); print('   %d: %.1f | %.1f %.1f %.1f | %.0f to %.0f | %.1f (%.1f) | %.1f | %.0f | %.0f (%.0f)'%(r,q[1][2],*[x[1] for x in q],q[2][3],q[0][3],q[1][4],z[4],q[1][8],100*q[1][5],q[1][6],z[6]))
    print('seconds over 15 psi, to 5200 rpm: 3rd %.1f, 4th %.1f'%tuple(sum(x[1]>15 and x[0]<5200 for x in L)/100 for L in(t,a)),'| speed at 5200 rpm: 3rd %.0f mph, 4th %.0f mph'%(20*5.2*.621,27*5.2*.621))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('F0',not any(x[2] for x in R.values()),'every function ran')
    a5,b5=U((3,2500,0),5200),U((4,2500,0),5200); say('F1',not any(a5[n]&b5[n] for n in N) and sum(len(a5[n]) for n in N)==sum(len(b5[n]) for n in N)==16,'to 5200 rpm both use 16 changed cells and share none: 3rd the 360 column, 4th the 350 column')
    say('F2',all(abs(x[2]-z[2])<.2 for r,x,z in D if r>3000) and all(abs(x[6]-350)<1 for r,x,z in D),'same boost target from 3200 rpm; torque request 350 in 4th all the way')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
