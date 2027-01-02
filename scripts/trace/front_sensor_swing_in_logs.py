#!/usr/bin/env python3
"""Row 520: does AFC swing at steady cruise (the sign of a slow front sensor, item 705)?  All raw logs (not in the repo), warm, closed loop, windows of 5 s with pedal within 2 points, rpm within 200 and airflow within 20 % of its middle.
Peak to peak and the number of crossings of its own mean, by folder in order of date.   front_sensor_swing_in_logs.py"""
import csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
L='/home/dean/personal/ae6l600l/logs/'; K=('time','RPM','MAF','Accelerator','AFC','CL/OL','ECT','MPH')
def one(f):
    R=[]; out=[]
    for q in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    i=0
    while i<len(R)-50:
        j=i
        while j<len(R) and 0<=R[j][0]-R[i][0]<5: j+=1
        w=R[i:j]; i=j if j>i else i+1
        if len(w)<60 or w[-1][0]-w[0][0]<4.5: continue
        c=list(zip(*w)); m=st.fmean(c[2])
        if max(c[3])-min(c[3])>2 or max(c[1])-min(c[1])>200 or max(c[2])-min(c[2])>.4*m or set(c[5])!={8.} or min(c[6])<160 or min(c[7])<20: continue
        a=c[4]; z=st.fmean(a); s=[x>z for x in a if abs(x-z)>.4]; out.append((m,max(a)-min(a),sum(p!=q for p,q in zip(s,s[1:]))))
    return os.path.basename(os.path.dirname(f)),os.path.getmtime(f),out
def main():
    F=[f for f in sorted(glob.glob(L+'**/log0*.csv',recursive=True)) if '_stale' not in f]; D={}
    with Pool(4) as p:
        for d,t,o in p.imap_unordered(one,F,2): D.setdefault(d,[]).extend(o)
    def key(d):
        m=re.match(r'(\d+)-(\d+)',d); return (int(m[1]),int(m[2])) if m else (99,0)
    print('folder | windows of 5 s | AFC peak to peak %: median, 90 % | crossings of the mean in 5 s: median | windows over 6 % with 4 or more crossings'); A=[]
    for d in sorted(D,key=key):
        o=D[d]
        if len(o)<15: continue
        p=sorted(x[1] for x in o); A+=o; print('%-28s %5d | %.1f %.1f | %.0f | %.1f %%'%(d[:28],len(o),st.median(p),p[int(.9*len(p))],st.median(x[2] for x in o),100*sum(x[1]>6 and x[2]>3 for x in o)/len(o)))
    for lo,hi in((0,10),(10,20),(20,40),(40,99)):
        o=[x for x in A if lo<=x[0]<hi]
        if len(o)>9: p=sorted(x[1] for x in o); print('all, %d to %d g/s: %d windows, median %.1f %%, 90 %% %.1f %%'%(lo,hi,len(o),st.median(p),p[int(.9*len(p))]))
if __name__=='__main__': main()
