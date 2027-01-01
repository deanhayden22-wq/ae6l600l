#!/usr/bin/env python3
"""Row 358: full pedal in 20.19e with the turbo model of emu_boost_loop_whole_program.py, in 2nd, 3rd and 4th gear, from several engine speeds, to 5200, 6000 and 6600 rpm.
How many of the cells that changed from 20.19c does each pull use for 0.1 s or more, and what should the log show on the best one?  Gears: 3rd from the logs, 2nd and 4th by the gear ratio (rpm per second with its square: inferred)."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import tested_cells_in_logs as T,emu_boost_loop_whole_program as B
W,PSI,at=B.W,B.PSI,B.at; ATM=14.4
GEAR={2:(13.6,1150.),3:(20.,550.),4:(27.,300.)}
NAME={'Target Boost_':'target','Max Wastegate Duty_':'max duty','Initial Wastegate Duty_':'start duty'}
TAB={n:(T.tab(n,T.A),T.tab(n,T.B)) for n in NAME}
CH={n:{(j,i) for j,r in enumerate(b[1]) for i,v in enumerate(r) if abs(v-a[1][j][i])>1e-6} for n,(a,b) in TAB.items()}
def pull(k):
    g,first,hold=k; v,acc=GEAR[g]; s=dict(p=0.,rpm=float(first)); d=[75.]
    st=lambda ped:dict(rpm=s['rpm'],pedal=ped,map=(s['p']+ATM)*PSI,maf=B.volts('20.19e',min(430.,.095*(s['p']+ATM)*s['rpm']/60)),speed=v*s['rpm']/1000)
    c=W.Car('20.19e',{**st(1.15),'map':500.,'maf':1.75},gear=g,force={**B.HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(15000); t0=c.t; L=[]
    def f(_,t):
        if t%10: return
        d.append(c.f(0x5C98)); d[:]=d[-8:]; s['rpm']=min(6650.,s['rpm']+acc/100); goal=at(B.HOLD,s['rpm'])+hold+.55*(d[0]-60)
        s['p']+=max(-30.,min(at(B.RISE,s['rpm']),(goal-s['p'])/.35))/100; c.state(st(4.4))
        L.append((s['rpm'],s['p'],c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x7E90),max(c.f(0x7D94+4*i) for i in range(4))*s['rpm']/1.2e8,c.f(0x8558),c.b(0x8298),14.7/c.f(0x7310),(t-t0)/1000))
    c.drive(int((6650-first)/acc*1000)+200,f); return k,L,sorted({q for t,q in c.said(t0)}),dict(c.e.bad)
def used(L,end):
    o={}
    for n in NAME:
        (X,Y),_=TAB[n][1]; w={}
        for x in L:
            if x[0]>end: break
            i,fx=T.ix(X,x[6]); j,fy=T.ix(Y,x[0])
            for a,b,z in((i,j,(1-fx)*(1-fy)),(i+1,j,fx*(1-fy)),(i,j+1,(1-fx)*fy),(i+1,j+1,fx*fy)): w[b,a]=w.get((b,a),0)+z*.01
        o[n]={q for q,z in w.items() if z>=.1}&CH[n]
    o['knock grid']={x[7] for x in L if x[0]<=end and x[7]<35}; return o
if __name__=='__main__':
    K=[(g,r,0) for g in GEAR for r in(2500,3000)]+[(3,2500,h) for h in(3,-3)]
    with Pool(8) as p: R={z[0]:z[1:] for z in p.map(pull,K,1)}
    print('cells changed in 20.19e:',{NAME[n]:len(v) for n,v in CH.items()},'(all rpm and torque columns; full pedal can only reach the last ones)'); best={}
    print('gear, from rpm | to 5200, 6000, 6600 rpm: seconds, changed cells used of target / max duty / start duty, knock grid cells')
    for k in K[:6]: print('  ',*k[:2],'|',' | '.join('%.1f s: %d %d %d, grid %s'%(sum(x[0]<=e for x in R[k][0])/100,*[len(used(R[k][0],e)[n]) for n in NAME],sorted(used(R[k][0],e)['knock grid'])) for e in(5200,6000,6600)),'|',R[k][1])
    a,hi,lo=(R[3,2500,h][0] for h in(0,3,-3)); g=lambda L,r:next(x for x in L if x[0]>=r)
    print('3rd from 2500 rpm, what the log should show | rpm: target psi | boost with a weak, middle, strong turbo | duty % strong to weak | timing | mixture asked | injectors open % (widest), middle turbo | torque request')
    for r in range(2800,6601,400): q=[g(L,r) for L in(lo,a,hi)]; print('   %d: %.1f | %.1f %.1f %.1f | %.0f to %.0f | %.1f | %.1f | %.0f | %.0f'%(r,q[1][2],*[x[1] for x in q],q[2][3],q[0][3],q[1][4],q[1][8],100*q[1][5],q[1][6]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    N=lambda k,e:sum(len(used(R[k][0],e)[n]) for n in NAME)
    say('R0',not any(x[2] for x in R.values()),'every function ran')
    say('R1',N((3,2500,0),6600)>=max(N(k,6600) for k in K[:6])-3,'3rd from 2500 to 6600 rpm uses %d changed cells; others %s'%(N((3,2500,0),6600),{k[:2]:N(k,6600) for k in K[:6]}))
    say('R2',N((3,2500,0),5200)>=.5*N((3,2500,0),6600),'stopping at 5200 rpm still uses %d of them'%N((3,2500,0),5200))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
