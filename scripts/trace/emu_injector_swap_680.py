#!/usr/bin/env python3
"""Row 356: the injector worksheet at 680 cc/min beside 1000 cc/min in the whole program (copies of 20.19e in memory): is the fuel today's, how long are the pulses, how much does 0.1 ms of wrong dead time cost, and how full are the injectors at the boost where P0108 comes (22.1 psi, item 535)?"""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_injector_swap_whole_program as SW
I=SW.I; M=SW.M
def use(cc): SW.CC=cc; SW.K=I.FLOW_NUMERATOR/cc/4916
def road(cc):
    use(cc or 550.7); g='f124' if cc else ''; return cc,SW.drive(g)[1]
def start(k): cc,t=k; use(cc or 550.7); return k,SW.crank(('f124' if cc else '',t))[2]
TOP=((5200,3.47),(5600,3.47),(6000,3.47),(6400,3.47))
def full(k):
    cc,rpm,load=k; use(cc or 550.7); W=SW.W; n='t%d'%cc; W.M.ROMS[n]=SW.swap('f124' if cc else ''); W.M.ROMS.setdefault('20.19e',M.ROMS['20.19e']); c=SW.Fuel(n,rpm,load,flex=SW.K if cc else 1.); c.run(4000)
    return k,max(c.f(0x7D94+4*i) for i in range(4))/1000,c.f(0x7D84)/1000 if c.f(0x7D84)>20 else c.f(0x7D84),c.b(0x7D80),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    CC=(0,680,1000)
    with Pool(9) as p: Z=p.map(job,[(road,c) for c in CC]+[(start,(c,t)) for c in CC for t in(-10.,20.,80.)]+[(full,(c,*q)) for c in CC for q in TOP],1)
    G=lambda f:dict((z[0],z[1:]) for n,z in Z if n==f); R={k:v[0] for k,v in G('road').items()}; ST={k:v[0] for k,v in G('start').items()}; F=G('full'); ok=[]
    print('point | pulse of cylinder 1 without dead time, real ms: today, 680, 1000 | fuel against today %: 680, 1000 | 0.1 ms of dead time is % of it: today, 680, 1000'); k={c:I.FLOW_NUMERATOR/c/4916 if c else 1. for c in CC}; w={}
    for n,*_ in SW.STEPS:
        v={c:R[c][n][0][0]*k[c] for c in CC}; w[n]=v; print('   %-12s| %.2f %.2f %.2f | %+.2f %+.2f | %.1f %.1f %.1f'%(n,*v.values(),*[100*(R[c][n][0][0]/max(1e-9,R[0][n][0][0])-1) for c in CC[1:]],*[10/max(.01,x) for x in v.values()]))
    print('cranking fuel at -10, 20, 80 C against today %:',{c:[round(100*(ST[c,t]/ST[0,t]-1),1) for t in(-10.,20.,80.)] for c in CC[1:]})
    print('load 3.47 (22.1 psi): widest of the four pulses ms, share of the time there is (120/rpm), dead time [7D84] not in it')
    for q in TOP: print('  ',*q,'|',', '.join('%s %.1f ms %.0f %%'%(c or 'today',F[c,*q][0],F[c,*q][0]/(120000/q[0])*100) for c in CC))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('E0',not any(x[-1] for x in F.values()),'every function ran')
    d=[100*(R[680][n][0][0]/R[0][n][0][0]-1) for n in w if R[0][n][0][0]>.05]; say('E1',max(map(abs,d))<.3,'680 cc with the whole worksheet: fuel within %.2f %% of today at every step'%max(map(abs,d)))
    say('E2',w['idle'][680]>1.35*w['idle'][1000],'idle pulse %.2f ms with 680, %.2f with 1000, %.2f today'%(w['idle'][680],w['idle'][1000],w['idle'][0]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
