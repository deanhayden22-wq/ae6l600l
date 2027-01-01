#!/usr/bin/env python3
"""Row 375: today's injectors, 680, 850 and 1000 cc/min side by side, each with its whole worksheet in a copy of 20.19e in memory.
Whole program: same fuel?  pulse at idle, light load, coasting.  Then how much boost each can feed at 90 % and 100 % open, from the boost the present ones feed at 100 % (item 519, 80 and 50 F air), and what is left for alcohol in the fuel.
Dead time DEAD ms is taken the same for all three: the data sheet will say otherwise."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_injector_swap_680 as S8
SW,I=S8.SW,S8.I; CC=(0,680,850,1000); DEAD=.81; ATM=14.4; RPM=(5200,5600,6000,6400)
FEED={80:(23.1,19.2,15.5,15.3),50:(21.1,17.3,13.8,13.6)}                                          # psi, item 519, cylinders 2 to 4 at 100 %
ALC={'pump gas':1.,'E30':1.13,'E85':1.42}                                                          # fuel volume for the same mixture, usual figures, not from the ROM
def psi(cc,air,rpm,share,fuel=1.):
    t=120000./rpm; p=FEED[air][RPM.index(rpm)]; return (p+ATM)*(cc or 550.7)/550.7*(share*t-DEAD)/(t-DEAD)/fuel-ATM
if __name__=='__main__':
    with Pool(11) as p: Z=p.map(S8.job,[(S8.road,c) for c in CC]+[(S8.full,(c,*q)) for c in CC for q in S8.TOP]+[(S8.start,(c,t)) for c in CC for t in(-10.,20.)],1)
    G=lambda f:dict((z[0],z[1:]) for n,z in Z if n==f); R={k:v[0] for k,v in G('road').items()}; F=G('full'); ST={k:v[0] for k,v in G('start').items()}; ok=[]; nm=lambda c:'%d cc'%(c or 551); k={c:I.FLOW_NUMERATOR/c/4916 if c else 1. for c in CC}
    print('pulse of cylinder 1 without dead time, ms |',' | '.join(map(nm,CC)),'| fuel against today, %'); w={}
    for n,*_ in SW.STEPS: w[n]={c:R[c][n][0][0]*k[c] for c in CC}; print('   %-12s|'%n,' | '.join('%.2f'%w[n][c] for c in CC),'|',*['%+.2f'%(100*(R[c][n][0][0]/max(1e-9,R[0][n][0][0])-1)) for c in CC[1:]])
    print('0.1 ms of wrong dead time in % of the fuel: idle |',' | '.join('%.1f'%(10/w['idle'][c]) for c in CC),'; full 5500 |',' | '.join('%.1f'%(10/w['full 5500'][c]) for c in CC))
    print('load 3.47 (22 psi, upper bound over 5600 rpm): widest pulse plus %.2f ms dead time, %% of the time there is'%DEAD)
    o={(c,q[0]):100*(F[c,*q][0]+DEAD)/(120000/q[0]) for c in CC for q in S8.TOP}
    for r in RPM: print('   %d |'%r,' | '.join('%.0f'%o[c,r] for c in CC))
    for air in(80,50):
        for sh in(1.,.9):
            print('boost it can feed, psi, %d F air, %.0f %% open | pump gas'%(air,100*sh)); [print('   %d |'%r,' | '.join('%.1f'%psi(c,air,r,sh) for c in CC)) for r in RPM]
    print('the same at 90 % open and 80 F with alcohol'); 
    for a in('E30','E85'): [print('   %s %d |'%(a,r),' | '.join('%.1f'%psi(c,80,r,.9,ALC[a]) for c in CC)) for r in(5200,6400)]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('I0',not any(x[-1] for x in F.values()),'every function ran')
    d=[100*(R[c][n][0][0]/R[0][n][0][0]-1) for c in CC[1:] for n in w if R[0][n][0][0]>.05]+[100*(ST[c,t]/ST[0,t]-1) for c in CC[1:] for t in(-10.,20.)]; say('I1',max(map(abs,d))<.5,'all three worksheets give today\'s fuel within %.2f %%, cranking included'%max(map(abs,d)))
    say('I2',all(psi(680,80,r,.9)>20 for r in(5200,5600)) and psi(680,80,6400,.9)<20<psi(850,80,6000,.9),'20 psi at 90 %% open, 80 F: 680 cc up to 5600 rpm (%.1f psi at 6400), 850 cc everywhere (%.1f at 6400)'%(psi(680,80,6400,.9),psi(850,80,6400,.9)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
