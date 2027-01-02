#!/usr/bin/env python3
"""Row 533: mixture, commanded mixture and timing in pedal presses with a cold engine against warm ones, raw logs of 20.18 to 20.19f (not in the repo).
Press: throttle +12 points within 0.35 s from under 40, rpm 1500 to 4000, FFB and both O2 readings present, no fuel cut in the second before (IPW over 0.5 ms).  wbo2 is the wideband (0.14 s late).   cold_press_in_logs.py"""
import collections,csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
E=((-.3,0),(0,.3),(.3,.6),(.6,1.),(1.,1.6)); B=((60,120),(120,150),(150,170),(170,215))
def one(f):
    R=[]; o=[]
    for q in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(q[x]) for x in('time','RPM','Throttle','ECT','wbo2','AFR','FFB','Timing','IPW','MAP','FBKC')])
        except Exception: pass
    i=25
    while i<len(R)-60:
        r=R[i]; k=i
        while k<len(R)-1 and R[k][0]-r[0]<.35: k+=1
        if 1500<r[1]<4000 and r[2]<40 and R[k][2]-r[2]>=12 and min(x[8] for x in R[i-25:k])>.5 and r[0]-R[i-25][0]<3 and abs(r[2]-R[i-5][2])<3:
            w=[x for x in R[i-15:i+80] if -.3<=x[0]-r[0]<1.8]; v=[]
            for a,b in E:
                y=[x for x in w if a<=x[0]-r[0]<b]; z=[x for x in w if a+.14<=x[0]-r[0]<b+.14]
                v.append((st.fmean(x[4] for x in z),st.fmean(x[5] for x in y),st.fmean(x[6] for x in y),st.fmean(x[7] for x in y),max(x[9] for x in y)) if y and z else None)
            if None not in v and 8<v[0][0]<19: o.append((r[3],r[1],v,min(x[10] for x in w)))
            i=k+30
        i+=1
    return o
if __name__=='__main__':
    F=[f for f in sorted(glob.glob(C.LOGS+'**/log0*.csv',recursive=True)) if '_stale' not in f and re.search(r'20\.1[89]',f)]
    with Pool(3) as p: X=[x for o in p.imap(one,F,2) for x in o]
    print(len(X),'presses'); print('coolant F | presses | seconds after the press | wideband, front sensor, FFB, timing, pressure psi absolute (medians); share with wideband over 16')
    for a,b in B:
        q=[x for x in X if a<=x[0]<b]; print('%d-%d | %d presses, rpm %.0f, with FBKC steps %d'%(a,b,len(q),st.median([x[1] for x in q] or [0]),sum(x[3]<0 for x in q)))
        if len(q)<5: continue
        for n,(s,e) in enumerate(E): y=[x[2][n] for x in q]; print('   %+.1f to %+.1f | %s | %.0f %%'%(s,e,' '.join('%.2f'%st.median(z[m] for z in y) for m in range(5)),100*sum(z[0]>16 for z in y)/len(y)))
