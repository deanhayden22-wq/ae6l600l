#!/usr/bin/env python3
"""Row 422: how far learned fuel (logged AFL) really moves with the season, and whether the local airflow error of winter (8 to 12 g/s, items 528, 594) reaches the fuel at 12 to 23 g/s.
Needs the raw logs (day files).  Closed loop (CL/OL = 8), coolant over 170 F, pedal down, airflow steady within 8 % over 1 s.  One line per drive: what the cell 6 to 23 g/s held, and AFL + AFC in narrow airflow steps."""
import csv,glob,os,re,sys
from multiprocessing import Pool
from statistics import mean,median
LOGS=os.environ.get('LOGS','/home/dean/personal/ae6l600l/logs'); B=((6,8),(8,10),(10,12),(12,16),(16,20),(20,23),(23,30),(30,40))
DAY=re.compile(r'(\d+)-(\d+) ?.*?(20\.1[89][a-f]?)')
def one(f):
    o={b:[] for b in B}; hist=[]; last=None; tmp=[]; iat=[]; t0=None; on=0.; pend={}; rel=None
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,g,afl,afc,ect,cl,ped,ia,wb=[float(r[k]) for k in('time','MAF','AFL','AFC','ECT','CL/OL','Accelerator','IAT','wbo2')]
        except (ValueError,KeyError,TypeError): continue
        if last is not None and 0<t-last<.5: on+=t-last
        else: tmp=[]
        last=t; tmp.append(g); tmp=tmp[-25:]
        if cl!=8 or ect<170 or ped<=0 or len(tmp)<25 or max(tmp)>1.08*min(tmp): continue
        iat.append(ia)
        for b in B:
            if b[0]<=g<b[1]: o[b].append((afl,afc,wb))
        if 6<=g<23: hist.append(afl)
    return f,o,hist,median(iat) if iat else None
if __name__=='__main__':
    F=[]
    for d in sorted(glob.glob(LOGS+'/*/')):
        m=DAY.match(os.path.basename(d[:-1])); q=[f for f in glob.glob(d+'*.csv') if not re.match(r'log\d',os.path.basename(f))]
        whole=[f for f in q if not re.search(r' day\d',f)]; q=whole or q          # day1 / day2 hold the same rows as the whole file
        if m and q and (int(m[1])>=7): F+=q
    with Pool(8) as p: R=p.map(one,F,1)
    key=lambda f:(lambda m:(int(m[1]),int(m[2])))(DAY.match(os.path.basename(os.path.dirname(f)))); R.sort(key=lambda r:(key(r[0]),r[0])); n=lambda f:os.path.basename(f)[:-4]
    print('drive | air F | cell 6..23: first, lowest, highest, last, median | AFL+AFC % (AFL) [minutes] at',*['%d-%d'%b for b in B])
    Z={}
    for f,o,h,ia in R:
        if len(h)<1500: continue
        s=' '.join('%+5.1f(%+.1f)[%.0f]'%(mean(a+b for a,b,_ in o[q]),mean(a for a,_,_ in o[q]),len(o[q])/1500) if len(o[q])>=300 else '   -   ' for q in B)
        print('%-24s %3.0f | %+.1f %+.1f %+.1f %+.1f %+.1f | %s'%(n(f),ia,h[0],min(h),max(h),h[-1],median(h),s)); Z[f]=(o,ia)
    for name,test in(('July, August',lambda m:m in(7,8)),('November, December',lambda m:m in(11,12)),('20.19c summer',None),('20.19c 11-20',None)):
        S=[o for f,(o,ia) in Z.items() if (test(key(f)[0]) if test else ('20.19c' in f and (key(f)[0]==11)==('11-20' in name)))]
        print('%-20s'%name,' '.join('%d-%d: %+.2f (%+.2f, AFC %+.2f; wb %.2f)'%(*q,*[(lambda v:sum(v)/max(1,len(v)))([g(x) for o in S for x in o[q]]) for g in(lambda x:x[0]+x[1],lambda x:x[0],lambda x:x[1],lambda x:x[2])]) for q in B))
