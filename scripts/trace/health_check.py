#!/usr/bin/env python3
"""Rows 554 and 562: compares one log (or a folder of logs) with what is normal on this car.  Normal = lowest and highest day value of the drives with 20.19c, 20.19e and 20.19f (raw logs, not in the repo), kept in docs/health-check.md and health_reference.json.
health_check.py LOG_OR_FOLDER     prints ok / LOOK per line
health_check.py --make            rebuilds the reference and the page table
health_check.py --test            each reference day against the others, and the older drives against all"""
import collections,csv,glob,json,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]; REF=os.path.join(H,'health_reference.json'); LOGS='/home/dean/personal/ae6l600l/logs/'
from past_throttle_by_log import air,BIN,SUMMER
BANDS=((2,5),(8,13),(24,33),(38,55))
NAMES={**{'trim%d'%k:'AFC + AFL at %d to %d g/s, %%'%b for k,b in enumerate(BANDS)},'idle rpm':'warm idle, rpm','idle air':'warm idle, airflow g/s','idle plate':'warm idle, throttle %','idle timing':'warm idle, timing deg','lam':'wideband AFR in closed loop at 24 to 33 g/s','past':'air past the throttle, g/s (0 in May and from 21 June to August)','dif':'wideband minus front sensor in closed loop, AFR','load_lo':'load at the same pressure, under 10 psi absolute, %','load_hi':'load at the same pressure, 10 to 16 psi absolute, %'}
SLACK={'trim0':1.5,'trim1':1.5,'trim2':1.,'trim3':1.,'idle rpm':15,'idle air':.3,'idle plate':.3,'idle timing':1.,'lam':.15,'past':.3,'dif':.1,'load_lo':1.,'load_hi':1.}
def read(files):
    """raw day values: single numbers and cells of load per psi, brought to 77 F with the exponent of row 550"""
    V=collections.defaultdict(list); L=collections.defaultdict(list); P=collections.defaultdict(list)
    for f in files:
        last=None
        for q in csv.DictReader(open(f,errors='replace')):
            try: t,a,l,g,e,cl,rpm,mp,i,ped,thr,tm,w,sp=[float(q[k]) for k in('time','AFC','AFL','MAF','ECT','CL/OL','RPM','MAP','IAT','Accelerator','Throttle','Timing','wbo2','MPH')]
            except Exception: last=None; continue
            if e<165 or rpm<500: last=None; continue
            if last and 0<t-last[0]<.3 and abs(rpm-last[1])<40 and abs(mp-last[2])<.3:
                if mp<8 and rpm>600 and abs(thr-last[3])<.5:
                    x=g*((i+459.67)/536.67)**.5; k=next((j for j in range(len(BIN)-1) if BIN[j]<=x<BIN[j+1]),None)
                    if k is not None: P[k].append(thr)
                if cl==8:
                    for k,(lo,hi) in enumerate(BANDS):
                        if lo<=g<hi: V['trim%d'%k].append(a+l)
                    if 24<=g<33 and 9<w<20: V['lam'].append(w); V['dif'].append(w-float(q['AFR']))
                if sp<1 and ped<.5 and rpm<1000:
                    for n,x in(('idle rpm',rpm),('idle air',g),('idle plate',thr),('idle timing',tm)): V[n].append(x)
                if rpm>1400 and mp<16.5: L[round(rpm/500)*500,round(mp)].append(g*60/rpm/mp*((i+459.67)/536.67)**.35)
            last=(t,rpm,mp,thr)
    z=[SUMMER[j][0]-air(st.median(v)) for j,v in sorted(P.items()) if len(v)>50]
    return {**{k:st.median(v) for k,v in V.items() if len(v)>=200},**({'past':st.median(z)} if len(z)>=5 else {})},{k:st.median(v) for k,v in L.items() if len(v)>=25}
def values(raw,mid):
    v,L=raw; v=dict(v)
    for n,lo,hi in(('load_lo',0,10),('load_hi',10,17)):
        x=[100*(y/mid[k]-1) for k,y in L.items() if k in mid and lo<=k[1]<hi]
        if len(x)>=6: v[n]=st.median(x)
    return v
def days():
    o=collections.defaultdict(list)
    for f in glob.glob(LOGS+'**/log0*.csv',recursive=True):
        d=os.path.relpath(f,LOGS).split('/')[0]
        if '_stale' not in f and re.match(r'\d+-\d+',d): o[d].append(f)
    return dict(o)
def one(x): return x[0],read(x[1])
def middle(R):
    m=collections.defaultdict(list); [m[k].append(y) for _,L in R.values() for k,y in L.items()]; return {k:st.median(v) for k,v in m.items() if len(v)>=3}
def span(R,mid):
    o=collections.defaultdict(list); [o[k].append(y) for raw in R.values() for k,y in values(raw,mid).items()]; s={k:(min(v),st.median(v),max(v),len(v)) for k,v in o.items()}; s['past']=(-.1,0.,.4,20); return s      # air past the throttle: 20 days of May to August, not the days since November
def judge(v,sp): return [(k,v[k],sp[k],sp[k][0]-SLACK[k]<=v[k]<=sp[k][2]+SLACK[k]) for k in NAMES if k in v and k in sp]
if __name__=='__main__':
    a=sys.argv[1]
    if a in('--make','--test'):
        with Pool(4) as p: R=dict(p.map(one,sorted(days().items()),1))
        N={d:r for d,r in R.items() if re.search(r'20\.19[cef]$',d)}
    if a=='--make':
        mid=middle(N); sp=span(N,mid); json.dump(dict(days=sorted(N),middle={'%d %d'%k:round(v,6) for k,v in sorted(mid.items())},span={k:[round(x,3) for x in v] for k,v in sp.items()}),open(REF,'w'),indent=0)
        print(len(N),'days'); [print('| %s | %.1f | %.1f to %.1f | %d |'%(NAMES[k],sp[k][1],sp[k][0],sp[k][2],sp[k][3])) for k in NAMES if k in sp]
    elif a=='--test':
        for d in N: M={x:r for x,r in N.items() if x!=d}; mid=middle(M); j=judge(values(N[d],mid),span(M,mid)); print('day left out',d,':',len(j),'values,','LOOK at '+', '.join('%s %.1f'%(k,v) for k,v,s,ok in j if not ok) if any(not x[3] for x in j) else 'all ok')
        mid=middle(N); sp=span(N,mid)
        for d in R:
            if d not in N: j=judge(values(R[d],mid),sp); print('older drive',d,':',len(j),'values,',', '.join('%s %.1f'%(k,v) for k,v,s,ok in j if not ok) or 'all ok')
    else:
        q=json.load(open(REF)); mid={tuple(map(int,k.split())):v for k,v in q['middle'].items()}; F=sorted(glob.glob(os.path.join(a,'log0*.csv'))) if os.path.isdir(a) else [a]
        j=judge(values(read(F),mid),q['span'])
        for k,v,s,ok in j: print('%-5s %-58s %7.1f   normal %.1f to %.1f'%('ok' if ok else 'LOOK',NAMES[k],v,s[0],s[2]))
        if not j: print('too little steady warm driving in this log')
