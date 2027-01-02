#!/usr/bin/env python3
"""Row 549: the drives around the June repairs, log by log (raw logs, not in the repo; what was repaired when: logs/rom_rev_map.csv).
6-13 log0001: two leaks after the turbo and the PCV leak.  6-13 log0002 to 0004 and 6-15: the two leaks sealed, PCV leak still there.  6-5 to 6-15 are all 20.17a.  6-21: PCV repaired, but also a new MAF curve (20.18), 10 % lower under 4.4 g/s, so that an idle trim of 20.17a has to be raised by 11 points to compare.
Warm engine.  Trims = AFC + AFL in closed loop.  Load at the same pressure: compared cell by cell (500 rpm, 1 psi) with 6-5, or for boost with log0001; 20 rows and more per cell.   june_leak_in_logs.py"""
import collections,csv,glob,os,statistics as st,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import cells_used_in_logs as C, leak_in_logs as K
L=(('6-3','6-3 20.17/log0001.csv'),('6-5','6-5 20.17a/log0001.csv'),('6-13 a','6-13 17a leak fix/log0001.csv'),('6-13 b','6-13 17a leak fix/log0002.csv'),('6-13 c','6-13 17a leak fix/log0003.csv'),('6-13 d','6-13 17a leak fix/log0004.csv'),('6-15','6-15/log0001.csv'),('6-21','6-21 pcv fix 20.18/6-21 6 logs combined.csv'))
def one(f):
    T=collections.defaultdict(list); M=collections.defaultdict(list); W=collections.defaultdict(list); last=None; iat=[]; D=[]
    for q in csv.DictReader(open(C.LOGS+f,errors='replace')):
        try: t,a,l,g,e,cl,rpm,mp,i,wg,thr,sp=[float(q[k]) for k in('time','AFC','AFL','MAF','ECT','CL/OL','RPM','MAP','IAT','wgdc','Throttle','MPH')]
        except Exception: last=None; continue
        if e<160 or rpm<500: last=None; continue
        if last and 0<t-last[0]<.3 and abs(rpm-last[1])<60 and abs(mp-last[2])<.5:
            if cl==8:
                for k,(lo,hi) in enumerate(K.BANDS):
                    if lo<=g<hi: T[k].append(a+l)
            if rpm>1400: M[round(rpm/500)*500,round(mp)].append(g*60/rpm/mp*(i+459.67)/530); iat.append(i)
            if sp<1 and rpm<900 and g<5: D.append((thr,g,mp))
        last=(t,rpm,mp)
    return {k:st.median(v) for k,v in T.items() if len(v)>=40},{k:st.median(v) for k,v in M.items() if len(v)>=20},st.median(iat) if iat else 0,max((x for v in M for x in [v[1]]),default=0),tuple(st.median(x) for x in zip(*D))+(len(D),) if len(D)>100 else None
if __name__=='__main__':
    R={n:one(f) for n,f in L if os.path.exists(C.LOGS+f)}; ref=R['6-5'][1]; a=R['6-13 a'][1]
    print('log | intake air F | AFC + AFL % at 2-5, 8-13, 24-33, 38-55 g/s | load at the same pressure against 6-5, %: under 10 psi absolute, 10 to 16 (cells) | over 16 psi absolute against 6-13 a (cells) | highest pressure psi absolute | warm idle')
    for n,(T,M,i,mx,D) in R.items():
        o=[[100*(v/b[k]-1) for k,v in M.items() if k in b and lo<=k[1]<hi] for b,lo,hi in((ref,0,10),(ref,10,16),(a,16,40))]
        print(n,'| %.0f |'%i,' '.join('%+.1f'%T[k] if k in T else '-' for k in range(4)),'|',' | '.join('%+.1f (%d)'%(st.median(x),len(x)) if x else '-' for x in o),'|',mx,'|','%.1f %% throttle, %.1f g/s, %.1f psi absolute (%d rows)'%D if D else '-')
