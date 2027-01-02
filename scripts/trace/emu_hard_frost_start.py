#!/usr/bin/env python3
"""Row 309: the first two minutes after a start at -20, -10, 0 and 20 C in the whole program with the engine model of emu_idle_whole_program.py, and the tables with a coolant axis the tune changed below 0 C.
Coolant and intake air stay where they are.  The cranking itself is not in the run."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M
from emu_idle_whole_program import Idle,bits
QUIET={'P0616','P0340','P0345','U0122','P0032','P0038','P0462','P2089','P2093','P0138'}
# P0616 = starter signal: the model turns the engine without one
TEMP=(-20.,-10.,0.,20.); AT=(1,2,5,10,20,30,45,60,90,120); NAMES=('20.19e','20.19c','stock')
def tables():
    """defined tables with a coolant axis whose cells at 32 F or colder differ between stock and 20.19e: name, axis there, stock, tune"""
    D=defs.load(); S_,T_=M.ROMS['stock'],M.ROMS['20.19e']; o=[]
    fl=lambda v:[y for x in v for y in(fl(x) if isinstance(x,(list,tuple)) else [x])]
    for t in sorted(D.tables,key=lambda t:t.name):
        for ax,isx in((t.x_axis,1),(t.y_axis,0)):
            if ax is None or not any(q in (ax.name or '') for q in('oolant','ECT')): continue
            try: A=[float(x) for x in fl(ax.read(T_))]; a,b=fl(t.read(S_)),fl(t.read(T_))
            except Exception: continue
            n=len(A); m=max(1,len(a)//n); cold=[i for i,x in enumerate(A) if x<=32.5]; two=bool(t.x_axis and t.y_axis)
            at=lambda v,i:[v[(r*n+i) if (isx or not two) else (i*m+r)] for r in range(m)]
            if any(at(a,i)!=at(b,i) for i in cold): o.append((t.name,[round(A[i]) for i in cold],[[round(x,2) for x in at(a,i)] for i in cold],[[round(x,2) for x in at(b,i)] for i in cold]))
    return o
def start(k):
    n,ect=k; c=Idle(n,1200.,start=ect); [c.hold(a,4,bits(ect)) for a in(0x6364,)]; c.hold(0x6552,1,1); o={}; cl=[None]
    def e(cc,t):
        t-=c.t0
        if cl[0] is None and c.b(0x7452): cl[0]=t/1000
        if t%1000==0 and t//1000 in AT: o[t//1000]=(round(c.true),round(c.f(0x895C)),round(c.f(0x7E90),1),round(c.f(0x62DC)/.84,1),round(14.7/c.f(0x7310),1),round(c.f(0x7D94)/1000,1))
    c.run(120000,e); return k,o,cl[0],[q for q in c.said(0)],dict(c.e.bad)
def table_dip():
    """rows of the two factory coolant tables around 0 C: cold enrichment 0x0AD604 (mean over load) and closed-loop target 0x0AD880"""
    import desc_types as d
    o={}
    for a in(0xAD604,0xAD880):
        q=[d.read_table(M.ROMS[n],a) for n in('20.19e','stock')]; t=q[0]; F=[x for r in t['values'] for x in(r if isinstance(r,(list,tuple)) else [r])]; ks=list(t['axes']); nx,ny=(len(t['axes'][k]) for k in ks[:2]); Y=[round(x) for x in t['axes']['y']]
        g=(lambda i:[F[y*nx+i] for y in range(ny)]) if ks[0]=='y' else (lambda i:F[i*nx:(i+1)*nx])
        o[hex(a)]=({y:round(sum(g(i))/len(g(i)),3) for i,y in enumerate(Y) if y<=40},q[0]['values']==q[1]['values'])
    return o
LOG='/home/dean/personal/ae6l600l/logs/12-9 20.19e/log0008.csv'
def logged():
    """the coldest start in the logs, 35.6 F = 2 C: seconds from the first row, coolant C, rpm, command, timing"""
    import csv
    o=[]; t0=None; nx=8
    for r in csv.DictReader(open(LOG,errors='replace')):
        try: t=float(r['time']); e=float(r['ECT'])
        except Exception: continue
        t0=t if t0 is None else t0
        if t-t0>=nx: o.append((nx,round((e-32)/1.8),round(float(r['RPM'])),round(float(r['FFB']),1),float(r['Timing']))); nx+=8
        if nx>72: break
    return o
if __name__=='__main__':
    with Pool(9) as p: R=p.map(start,[(n,x) for n in NAMES for x in TEMP],1)
    G={k:(o,cl,cod) for k,o,cl,cod,_ in R}; ok=[]
    print('defined tables with a coolant axis, cells at 32 F and colder that the tune changed: axis F, stock, 20.19e')
    for n,X,a,b in tables(): print('  ',n,X,a,'->',b)
    print('start at C | at',*AT,'s: rpm (target) timing, throttle %, commanded AFR, injector ms | closed loop from s')
    for (n,x),(o,cl,_) in G.items(): print('  ',n,'%d'%x,'|',' | '.join('%d(%d) %.0f %.0f %.1f %.1f'%o[a] for a in AT),'|',cl)
    D=table_dip(); print('factory tables by coolant C (mean over load), same as stock:',D); L=logged(); print('log, start at 2 C: s, coolant, rpm, command, timing',L)
    new={k:[c for _,c in v[2] if c not in QUIET] for k,v in G.items()}
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('H0',not any(b for *_,b in R),'every function ran')
    say('H1',all(abs(o[a][0]-o[a][1])<100 for o,_,_ in G.values() for a in(10,45,120) if not(o is G['20.19c',20.][0] or o is G['20.19e',20.][0] or o is G['stock',20.][0])),'at 0 C and below the idle target is held from 10 s on, stock and tune')
    say('H2',all(abs(G['20.19e',x][0][a][4]-G['stock',x][0][a][4])<.3 for x in TEMP for a in(20,45,120)),'commanded mixture of tune and stock within 0.3 AFR from 20 s on')
    say('H3',G['20.19e',0.][0][45][4]<G['20.19e',-10.][0][45][4]-1 and all(v[1] and v[0][0]>1.3*v[0][-10] and v[0][0]>1.3*v[0][10] for v in D.values()),'at 0 C more fuel than at -10 C; the tables are the factory ones')
    say('H4',not any(new.values()),'no fault codes beyond those of the unconnected parts: '+str({k:v for k,v in new.items() if v}))
    say('H5',all(1450<r[2]<1650 for r in L) and L[0][3]<10<L[-1][3],'the logged start at 2 C: 1490 to 1635 rpm, command from 8.9 to over 13 in 70 s while the engine warms up')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
