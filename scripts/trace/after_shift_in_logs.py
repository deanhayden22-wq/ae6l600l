#!/usr/bin/env python3
"""Row 516: timing in the 1.5 s after a gear change in the raw 20.19c, e, f logs (not in the repo): against steady rows of the same rpm and pressure, and against the timing maps at the load of that row, with and without the ECU's lag (k 0.09 per half turn).
Shift: pedal shut within the last 1.5 s and rpm now 400 lower than just before (knock_moments.py, item 961).  Rows with FBKC or FLKC off 0 are left out.   after_shift_in_logs.py"""
import collections,csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
B='Base Timing Primary Non-Cruise'; N='Knock Correction Advance Max Non-Cruise'; EDGE=(0,.15,.3,.5,.7,1.,1.5)
def one(f):
    v=re.search(r'20\.19([cef])',f)
    if not v: return []
    v='20.19'+v[1]; T=lambda n:(C.DF.get(n).read(C.ROM[v]),*C.A(n,v)); b,c,k=T(B),T(C.COMP),T(N); L=lambda z,x,y:C.two(z[0],z[1],z[2],x,y); R=[]; lag=last=None
    for q in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mph,fb,fl,ped,mp,tim,maf,ect,iam,iat=[float(q[x]) for x in('time','RPM','MPH','FBKC','FLKC','Accelerator','MAP','Timing','MAF','ECT','IAM','IAT')]
        except Exception: continue
        dt=t-last if last is not None else 0.; last=t; x=maf*60/max(rpm,1)*(1+L(c,mp-14.7,rpm)/100); lag=x if lag is None or not 0<dt<.3 else lag+(1-.91**(rpm/60*2*dt))*(x-lag); R.append((t,rpm,mph,fb,fl,ped,mp,tim,x,lag,ect,iam))
    out=[]; shut=None
    for i,r in enumerate(R):
        if r[5]<.5: shut=i
        if i<40 or r[1]<1200 or r[6]<9 or r[3] or r[4] or not 160<=r[10]<=205 or r[11]<1 or not 0<=r[0]-R[i-25][0]<1.5: continue
        since=r[0]-R[shut][0] if shut is not None else 99; m=None
        if 0<=since<1.5:
            if r[2]>=15 and max(y[1] for y in R[max(0,shut-12):i])-r[1]>400: m=next(a for a,e in enumerate(EDGE[1:]) if since<e)
        elif r[5]-min(y[5] for y in R[i-25:i])<=5 and abs(r[6]-R[i-25][6])<2: m=-1
        if m is not None: w=lambda z:L(b,z,r[1])+L(k,z,r[1])*r[11]; out.append((m,(int(r[1]//400),int(r[6]//2)),r[7],r[7]-w(r[8]),r[7]-w(r[9]),r[8]-r[9],r[5]))
    return out
def main():
    F=[f for f in sorted(glob.glob(C.LOGS+'**/log0*.csv',recursive=True)) if '_stale' not in f]
    with Pool(4) as p: X=[x for o in p.imap(one,F,2) for x in o]
    S=collections.defaultdict(list); [S[x[1]].append(x[2]) for x in X if x[0]<0]; S={k:st.fmean(v) for k,v in S.items() if len(v)>20}
    print('%d steady rows, %d rows after a shift'%(sum(x[0]<0 for x in X),sum(x[0]>=0 for x in X)))
    print('s since the pedal was shut | rows | logged timing against steady rows of the cell | against the maps: at the load of the row, at the lagged load (medians) | load minus lagged load')
    for nm,ok in(('all',lambda x:True),('over 9 psi absolute to 14.7',lambda x:x[1][1]<7),('boost',lambda x:x[1][1]>=8),('pedal over 60 %',lambda x:x[6]>60)):
        print(nm)
        for m in range(-1,len(EDGE)-1):
            q=[x for x in X if x[0]==m and ok(x)]; g=[x[2]-S[x[1]] for x in q if x[1] in S]
            if len(q)>19 and g: print('  %-9s %6d | %+.2f | %+.2f %+.2f | %+.3f'%('steady' if m<0 else '%.2f-%.2f'%EDGE[m:m+2],len(q),st.fmean(g),st.median(x[3] for x in q),st.median(x[4] for x in q),st.fmean(x[5] for x in q)))
if __name__=='__main__': main()
