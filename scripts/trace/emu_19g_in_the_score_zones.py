#!/usr/bin/env python3
"""Row 425: does 20.19g leave the zones of score_log.py and the full pedal pull as docs/next-steps-with-the-car.md assumes?
A: steady points in the highway and pull-away zone, whole program, the same pressure and airflow sensor voltage for 20.19e, f and g.  B: full pedal in 3rd from 2000 rpm with the turbo model of item 587, the same true air for the three.
Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f_in_halves as S,emu_staged_19f_full_pedal as P
REV=('20.19e','20.19f','20.19g'); Z={'highway':S.Z['highway'],'pull-away':S.Z['pull-away'],'hot zone':[(2600,1.1),(2800,1.1)]}
def job(k): return ('pt',)+S.pt(k[1]) if k[0]=='pt' else ('pull',)+P.pull(k[1])
if __name__=='__main__':
    J=[('pull',(n,3,60)) for n in REV]+[('pt',(n,s)) for n in REV for v in Z.values() for s in v]
    with Pool(4) as p: O=p.map(job,J,1)
    R={z[1]:z[2:] for z in O if z[0]=='pt'}; L={z[1][0]:z[2:] for z in O if z[0]=='pull'}; d=lambda s,i,a='20.19f',b='20.19g':R[b,s][i]-R[a,s][i]
    print('A: f less e | g less f: timing, cam, mixture, pulse %')
    for z,v in Z.items():
        for s in v: print('   %-9s %d %.2f | %s | %s'%(z,*s,*(' '.join('%+.2f'%x for x in(d(s,0,a,b),d(s,1,a,b),d(s,2,a,b),100*d(s,3,a,b)/R[a,s][3])) for a,b in((REV[0],REV[1]),(REV[1],REV[2])))))
    print('B: 3rd, full pedal, 60 F | rpm: load, boost, duty, timing, mixture, cam for e / f / g'); g=lambda n,r:next(z for z in L[n][0] if z[0]>=r)
    for r in P.RP: print('   %d |'%r,' / '.join('%.2f %.1f %.0f %.1f %.2f %.0f'%(q[5],q[2],q[3],q[4],q[6],q[7]) for q in(g(n,r) for n in REV)))
    ok=[]; near=lambda i,a,b:max(abs(u[i]-v[i]) for u,v in zip(L[a][0],L[b][0]))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('T0',not any(r[-1] for r in R.values()) and not any(r[-1] for r in L.values()),'every function ran')
    say('T1',all(abs(d(s,0))<.05 and abs(d(s,1))<.1 for s in Z['highway']),'20.19g leaves timing and cam of the highway zone as in 20.19f (within 0.05 and 0.1 degrees)')
    say('T2',min(d(s,1) for s in Z['pull-away'])<-2 and all(abs(d(s,0))<.05 for s in Z['pull-away']),'20.19g takes cam off in the pull-away zone (most %.1f), steady timing the same'%min(d(s,1) for s in Z['pull-away']))
    say('T3',near(2,'20.19f','20.19g')<.05,'boost of the pull the same in f and g'); print('largest in the pull, e to f and f to g: boost %.2f %.2f, duty %.2f %.2f, timing %.2f %.2f, mixture %.2f %.2f'%tuple(near(i,a,b) for i in(2,3,4,6) for a,b in(('20.19e','20.19f'),('20.19f','20.19g')))); print('codes:',[L[n][1] for n in REV]); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
