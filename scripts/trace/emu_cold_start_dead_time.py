#!/usr/bin/env python3
"""Row 367: starts of a copy of 20.19e with the worksheet for 1000 or 680 cc/min injectors, when the dead time in the table is not that of the real injectors.  Cranking fuel straight from the cranking functions; then the idle engine and exhaust of emu_cold_start_alcohol.py for a minute.
error = table minus real dead time in ms: + gives too much fuel, - too little.  The engine model does not stall or misfire; lambda says what the cylinders get.  About 1 minute."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_injector_swap_whole_program as J, emu_cold_start_alcohol as A
ERR=(-.3,-.2,-.1,0.,.1,.2,.3); COLD=(0.,20.,80.); AT=(5,10,20,40,60)
def use(cc): J.CC=cc; J.K=J.I.FLOW_NUMERATOR/cc/4916; A.N='d%d'%cc; J.W.M.ROMS[A.N]=J.swap('f124'); return J.K
def start(k):
    cc,t,e=k; K=use(cc); c=A.Start(t,K,12 if t>50 else 30); raw=c.e.f
    c.f=lambda a:(lambda v:v+1000*e if a==0x7D94 and v>200 else v)(raw(a))            # what the injector really passes
    o={}; cl=[None]; lo=[9.,0.]; hi=[0.]
    def each(ms):
        if cl[0] is None and c.b(0x7448): cl[0]=ms/1000
        if 3000<=ms and (cl[0] is None or ms<cl[0]*1000): lo[0]=min(lo[0],c.lam); hi[0]=max(hi[0],c.lam)
        if ms%1000==0 and ms//1000 in AT: o[ms//1000]=(c.lam,raw(0x7D94)/1000,100*(raw(0x76D4)-1),100*raw(0x7878),c.true)
    c.go(60000,each); return k,o,cl[0],lo[0],hi[0],dict(c.e.bad)
def crank(k): cc,t=k; use(cc); return k,J.crank(('f124',t))[2]*J.K
if __name__=='__main__':
    CC=(1000.,680.)
    with Pool(11) as p: a=p.map_async(crank,[(c,t) for c in CC for t in(-10.,)+COLD],1); Z=p.map(start,[(c,t,e) for c in CC for t in COLD for e in ERR],1); Q=dict(a.get())
    R={z[0]:z[1:] for z in Z}; ok=[]
    print('cranking pulse in ms without dead time, and fuel % for 0.1 / 0.3 ms of error, at coolant C'); 
    for c in CC: print('   %d cc |'%c,' | '.join('%d: %.1f ms, %.1f / %.1f %%'%(t,Q[c,t],10/Q[c,t],30/Q[c,t]) for t in(-10.,)+COLD))
    print('coolant C at start, error ms | closed loop from s, leanest and richest lambda before it | lambda at',*AT,'s | AFC + AFL % at 60 s | pulse ms, rpm at 10 s')
    for c in CC:
        print('   %d cc'%c)
        for t in COLD:
            for e in ERR: o,cl,lo,hi,_=R[c,t,e]; print('     %3d %+.1f | %s %.2f %.2f |'%(t,e,cl,lo,hi),' '.join('%.2f'%o[x][0] for x in AT),'| %+.0f | %.2f %d'%(o[60][2]+o[60][3],o[10][1],o[10][4]))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('T0',not any(r[4] for r in R.values()),'every function ran')
    say('T1',max(30/v for (c,t),v in Q.items() if t<=20)<3 and max(30/v for v in Q.values())<12,'cranking: 0.3 ms is at most %.1f %% of the fuel up to 20 C and %.1f %% hot'%(max(30/v for (c,t),v in Q.items() if t<=20),max(30/v for v in Q.values())))
    say('T2',all(R[c,t,-.1][2]<1.1 for c in CC for t in COLD),'0.1 ms too short: leanest lambda before closed loop %s'%{(int(c),int(t)):round(R[c,t,-.1][2],2) for c in CC for t in COLD})
    say('T3',all(abs(R[c,t,e][0][60][0]-R[c,t,0][0][60][0])<.01 for c in CC for t in COLD for e in(-.1,.1)),'within 0.1 ms the trims have taken it out after a minute')
    say('T4',abs(R[1000,80,-.3][0][60][0]-1)>.1,'0.3 ms too short on a hot 1000 cc engine: still lambda %.2f after a minute, AFC at its limit'%R[1000,80,-.3][0][60][0])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
