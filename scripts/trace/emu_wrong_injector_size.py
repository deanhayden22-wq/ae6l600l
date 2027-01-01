#!/usr/bin/env python3
"""Row 368: a copy of 20.19e with the 1000 cc/min worksheet and injectors whose real flow is not 1000.  Closed loop and exhaust of emu_dead_time_from_trims.py.  Full pedal right after the flash; then a minute each at 10, 28 and 43 g/s and at idle; full pedal again; then 3.5 minutes at 28 g/s until the learning is finished.
The codes: the P0171 / P0172 function 0x071ABA alone, as in emu_lean_rich_codes.py (item 328), for its limit by airflow; in the whole program the made-up car carries other codes that hold it back.
error + = the injectors give more than set (rich).  About 2.5 minutes."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_dead_time_from_trims import C,K
ERR=(-40,-30,-25,-20,-15,-10,-5,0,5,10,15,20,30,40); PT=(('10 g/s',2000,.3),('28 g/s',2800,.6),('43 g/s',4000,.65),('idle',850,.25))
def one(e):
    x=C('x',2000,.3,flex=K); x.flow=e; out={}; said=[]
    def full(n): x.go(4500,2.4); x.run(4000); out[n]=(x.lam,1/x.f(0x7310),100*x.f(0x7878),x.b(0x7448))
    x.run(14000); full('full, new')
    for n,rpm,load in PT: x.go(rpm,load); x.run(60000); a,b=x.trims(); out[n]=(x.lam,a,b,x.f(0x77C8))
    full('full, learned'); cells=x.learned(); x.go(*PT[1][1:]); x.run(210000); return e,out,cells,x.trims()+(x.lam/x.f(0x77C8),),dict(x.e.bad)
def limit(g):
    src=open(os.path.join(H,'emu_lean_rich_codes.py')).read(); n={'__file__':os.path.join(H,'emu_lean_rich_codes.py')}; out=sys.stdout; sys.stdout=open(os.devnull,'w'); exec(src[:src.index('l, h = run(')],n); sys.stdout=out
    hit=lambda v:n['run'](n['new']({n['L'](0x97B4):v,n['L'](0x63CC):float(g)}),230)
    def edge(a,b):
        for _ in range(8): m=(a+b)/2; a,b=(a,m) if hit(m) else (m,b)
        return b
    return g,edge(1.,1.6),edge(1.,.4)
if __name__=='__main__':
    with Pool(12) as p: a=p.map_async(limit,(4,10,20,28,40,60),1); R={z[0]:z[1:] for z in p.map(one,ERR,1)}; LIM={g:(x,y) for g,x,y in a.get()}
    print('limit of P0171 and P0172, total correction % by airflow g/s:',', '.join('%d: %+.0f / %+.0f'%(g,100*(x-1),100*(y-1)) for g,(x,y) in LIM.items()))
    print('flow error % | full pedal right after the flash: lambda / asked | AFC + AFL (AFL) % after a minute at',' | '.join(n for n,*_ in PT),'| lambda over target there | full pedal after that: lambda / asked | four learned cells % | 28 g/s after 3.5 minutes more: AFC, AFL, lambda over target')
    for e in ERR:
        o,c,q,_=R[e]; r=lambda n:o[n][0]/o[n][1]; print('   %+3d | %.3f |'%(e,r('full, new')),' | '.join('%+.1f (%+.1f)'%(o[n][1]+o[n][2],o[n][2]) for n,*_ in PT),'|',' '.join('%.2f'%(o[n][0]/o[n][3]) for n,*_ in PT),'| %.3f |'%r('full, learned'),*c,'| %+.1f %+.1f %.2f'%q)
    ok=[]; b=R[0][0]; rel=lambda e,n:100*(R[e][0][n][0]/R[e][0][n][1]/(b[n][0]/b[n][1])-1)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('Z0',not any(r[3] for r in R.values()),'every function ran')
    say('Z1',all(abs(rel(e,'full, new')-100*(1/(1+e/100)-1))<1 for e in ERR),'first full pedal: the whole error is there; lambda against no error, %%: %s'%{e:round(rel(e,'full, new'),1) for e in ERR})
    say('Z2',all(abs(rel(e,'full, learned'))<2.5 for e in ERR if -10<=e<=15),'after four minutes of learning: %s'%{e:round(rel(e,'full, learned'),1) for e in ERR})
    tot=lambda e:R[e][2][0]+R[e][2][1]-R[0][2][0]-R[0][2][1]; x,y=LIM[28]; say('Z3',tot(-20)<100*(x-1)<tot(-25) and tot(30)>100*(y-1)>tot(40),'total correction at 28 g/s: %s; the code limits there are %+.0f and %+.0f'%({e:round(tot(e)) for e in ERR},100*(x-1),100*(y-1)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
