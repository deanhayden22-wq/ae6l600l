#!/usr/bin/env python3
"""Rows 549, 550, 553: from all raw logs with a warm engine (logs are not in the repo): per drive the total correction AFC + AFL in closed loop at four airflows, the load at the same pressure and rpm against the middle of all drives, and AFL in full pedal pulls.
leak_in_logs.py trims | load | pulls"""
import collections,csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import cells_used_in_logs as C
BANDS=((2,5),(8,13),(24,33),(38,55))
def files():
    o=collections.defaultdict(list)
    for f in glob.glob(C.LOGS+'**/*.csv',recursive=True):
        d=os.path.relpath(f,C.LOGS).split('/')[0]
        if '_stale' not in f and re.search(r'/(log0[^/]*|6-21[^/]*)\.csv$',f) and re.match(r'\d+-\d+',d): o[d].append(f)
    return sorted(o.items(),key=lambda x:(0 if int(re.match(r'\d+',x[0])[0])>=4 else 1,*map(int,re.match(r'(\d+)-(\d+)',x[0]).groups()),x[0]))
def one(x):
    d,F=x; T=collections.defaultdict(list); L=collections.defaultdict(list); P=[]; Q=[]
    for f in F:
        last=None; pull=[]
        for q in csv.DictReader(open(f,errors='replace')):
            try: t,a,l,g,e,cl,rpm,mp,atm,ped=[float(q[k]) for k in('time','AFC','AFL','MAF','ECT','CL/OL','RPM','MAP','ATM(psi)','Accelerator')]; iat=float(q['IAT'])
            except Exception: last=None; continue
            if e<160 or rpm<500: last=None; continue
            if ped>60 and g>100 and cl!=8: pull.append((l,g))
            else:
                if len(pull)>=10: P.append(st.fmean(p[0] for p in pull))
                pull=[]
            if last and 0<t-last[0]<.3 and abs(rpm-last[1])<40 and abs(mp-last[2])<.3:
                if cl==8:
                    for k,(lo,hi) in enumerate(BANDS):
                        if lo<=g<hi: T[k].append(a+l)
                if rpm>1400 and mp<16.5: L[round(rpm/500)*500,round(mp)].append(g*60/rpm/mp); Q.append(iat)
            last=(t,rpm,mp)
    return d,{k:(st.median(v),len(v)) for k,v in T.items() if len(v)>=60},{k:(st.median(v),len(v)) for k,v in L.items() if len(v)>=25},P,(st.median(Q) if Q else 0.)
if __name__=='__main__':
    w=sys.argv[1]
    with Pool(4) as p: R=p.map(one,files(),1)
    if w=='trims':
        print('drive | AFC + AFL % (rows) at 2-5, 8-13, 24-33, 38-55 g/s')
        for d,T,L,P,I in R: print(d,'|',' | '.join('%+.1f (%d)'%T[k] if k in T else '-' for k in range(4)))
    if w=='load':
        mid=collections.defaultdict(list); [mid[k].append(v[0]) for _,_,L,_,_ in R for k,v in L.items()]; mid={k:st.median(v) for k,v in mid.items() if len(v)>=8}
        print(len(mid),'cells of rpm and pressure seen in 8 or more drives'); print('drive | load against the middle of all drives at the same rpm and pressure %, under 10 psi absolute, 10 to 16 psi | cells | intake air F')
        for d,T,L,P,I in R:
            o=[[100*(v[0]/mid[k]-1) for k,v in L.items() if k in mid and lo<=k[1]<hi] for lo,hi in((0,10),(10,17))]; print(d,'|',' | '.join('%+.1f'%st.median(x) if len(x)>=3 else '-' for x in o),'|',*map(len,o),'| %.0f'%I)
    if w=='pulls':
        print('drive | pulls | AFL % in them: lowest, middle, highest')
        for d,T,L,P,I in R:
            if P: print(d,'|',len(P),'| %+.1f %+.1f %+.1f'%(min(P),st.median(P),max(P)))
