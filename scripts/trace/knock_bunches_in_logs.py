#!/usr/bin/env python3
"""Row 354: the two bunches of knock steps of the 20.19e trip (12-9, log0001 from 1100 s, log0004 from 89850 s) against driving at the same rpm and load without knock.
Cam cells of item 539 only, warm.  For each box of 200 rpm and load 0.1: one-second means; knock = a step of FBKC or FLKC down by more than 0.2.  Raw logs, not in the repo."""
import csv,glob,os,statistics as st,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import tested_cells_in_logs as T
COL=('Timing','avcs','IAT','ECT','EGT','wbo2','FFB','MPH','Throttle','Accelerator','FLKC','IAM','AFL','AFC','ATM(psi)','wgdc','boost','since')
def read(f):
    """list of knock events and of calm seconds: (time, rpm, load, {column: mean})"""
    o=[]; p=q0=None; w=[]; since=0.; last=-99
    for q in csv.DictReader(open(f,errors='replace')):
        try: r={k:float(q[k]) for k in T.KEY+('IAT','Throttle','EGT','wbo2','IAM','AFL','AFC')}
        except Exception: continue
        dt=r['time']-p if p is not None else 0; p=r['time']; r['load']=l=r['MAF']*60/r['RPM'] if r['RPM']>0 else 0
        if not 0<dt<.3 or r['RPM']<700 or r['ECT']<160: q0=None; w=[]; since=0.; continue
        since=since+dt if r['CL/OL']==10 else 0.; r['since']=since; r['boost']=r['MAP']-r['ATM(psi)']
        kn=bool(q0) and ((r['FBKC']<q0['FBKC']-.2 and r['FBKC']<0) or (-3<r['FLKC']-q0['FLKC']<-.2 and r['FLKC']<0)); q0=r
        if kn and r['time']-last>2 and len(w)>8: m=w[-12:]; o.append((1,r['time'],r['RPM'],l,{c:st.mean(y[c] for y in m) for c in COL})); last=r['time']; w=[]; continue
        w.append(r)
        if w[-1]['time']-w[0]['time']>=1.:
            if r['time']-last>3: L=[y['load'] for y in w]; o.append((0,r['time'],st.mean(y['RPM'] for y in w),st.mean(L),{c:st.mean(y[c] for y in w) for c in COL}))
            w=[]
    return f,o
def cam(rpm,l): x=T.TAB[T.T[4][0]]; return l>.5 and abs(T.look(x[0],l,rpm)-T.look(x[1],l,rpm))>=.5
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(read,sorted(glob.glob(T.LOGS%'[ce]',recursive=True)),1)
    BU=(('12-9 20.19e/log0001',1100,1500),('12-9 20.19e/log0004',89840,90350)); inb=lambda f,t:next((i for i,(n,a,b) in enumerate(BU) if n in f and a<=t<=b),None)
    G=defaultdict(list)
    for f,o in Z:
        e='20.19e' in f
        for k,t,r,l,v in o:
            if not cam(r,l) or r<2600: continue
            i=inb(f,t); G[('bunch %d '%(i+1) if i is not None else ('same trip, rest ' if '12-9' in f else 'other 20.19e ' if e else '20.19c '))+('knock' if k else 'calm')].append((t,r,l,v))
    ref=G['bunch 1 knock']+G['bunch 2 knock']; box=lambda r,l:(int(r//200),int(l*10)); want=defaultdict(int)
    for x in ref: want[box(x[1],x[2])]+=1
    print('group | events or seconds | rpm, load |',', '.join(COL),'| each group weighted to the boxes of the knock events')
    for n in sorted(G):
        g=defaultdict(list); [g[box(x[1],x[2])].append(x) for x in G[n]]; com=[b for b in want if b in g]; W=sum(want[b] for b in com)
        if not W: continue
        m=lambda fn:sum(want[b]*st.mean(fn(x) for x in g[b]) for b in com)/W
        print('  %-22s| %5d | %.0f %.2f |'%(n,len(G[n]),m(lambda x:x[1]),m(lambda x:x[2])),' '.join('%.4g'%m(lambda x:x[3][c]) for c in COL),'| boxes %d of %d'%(W,len(ref)))
    import random
    random.seed(1); E=[x for n in G if 'knock' in n and 'c ' not in n[:7] for x in G[n]]; C=[x for n in G if 'calm' in n and not n.startswith('20.19c') for x in G[n]]; cb=defaultdict(list); [cb[box(x[1],x[2])].append(x) for x in C]
    print('all %d events of 20.19e over 2600 rpm against calm seconds of the same boxes: middle of the events | middle and 5 to 95 %% of 2000 random draws of calm seconds from the same boxes'%len(E))
    E=[x for x in E if len(cb[box(x[1],x[2])])>5]
    for c in COL:
        q=st.median(x[3][c] for x in E); D=sorted(st.median(random.choice(cb[box(x[1],x[2])])[3][c] for x in E) for _ in range(2000)); print('   %-11s %7.2f | %7.2f (%.2f to %.2f)%s'%(c,q,D[1000],D[100],D[1899],'  <-- outside' if q<D[100] or q>D[1899] else ''))
    sh=lambda L:'%.0f %% within 1 s, %.0f %% within 3 s of going to open loop'%tuple(100*sum(x[3]['since']<a for x in L)/len(L) for a in(1,3)); print('   events:',sh(E),'| calm:',sh([y for x in E for y in cb[box(x[1],x[2])]]))
    al=[x[2] for n in G if 'knock' in n and not n.startswith('20.19c') for x in G[n]]; print('   load of all %d events over 2600 rpm in the cam cells: under 1.06: %d, 1.06 to 1.3: %d, over 1.3: %d'%(len(al),sum(l<1.06 for l in al),sum(1.06<=l<1.3 for l in al),sum(l>=1.3 for l in al)))
    for i,(n,a,b) in enumerate(BU):
        o=next(o for f,o in Z if n in f); k=[x for x in o if a<=x[1]<=b]
        print(n,'from',a,'to',b,': every 20 s: mph, rpm, load, boost, timing, cam, intake F, wideband, FLKC | knock steps in it')
        for t in range(a,b,20):
            v=[x for x in k if t<=x[1]<t+20]; c=[x for x in v if not x[0]]
            if c: m=lambda q:st.mean(x[4][q] for x in c); print('   %d | %.0f %.0f %.2f %.1f | %.1f %.1f %.0f %.1f %.2f | %d'%(t,m('MPH'),st.mean(x[2] for x in c),st.mean(x[3] for x in c),m('boost'),m('Timing'),m('avcs'),m('IAT'),m('wbo2'),m('FLKC'),sum(x[0] for x in v)))
