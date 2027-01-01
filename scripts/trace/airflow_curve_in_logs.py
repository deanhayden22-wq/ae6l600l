#!/usr/bin/env python3
"""Row 340: how far the 20.19c / 20.19e airflow curve is off at each of its points, from the raw logs (not in the repo).
Open loop: wideband (0.32 s later) against the command.  Closed loop: AFC + AFL with the sign turned.  + = the curve reads too much air (mixture richer than asked).
Calm stretches only: MAF voltage within 0.06 V (0.12 V above 2.9 V) for 0.6 s, command within 0.3 AFR.  Also how bumpy the curve is: each point against a straight line (log airflow over volts) through its neighbours two steps away."""
import csv,glob,math,os,statistics as st,sys
from collections import deque,defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
KEY=('time','wbo2','FFB','AFC','AFL','RPM','MAF(V)','MAF','IPW','ECT')
def read(f):
    o=[]; w=deque(); last=-9
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=tuple(float(r[k]) for k in KEY)
        except Exception: continue
        if w and not 0<x[0]-w[-1][0]<.3: w.clear()
        w.append(x)
        while x[0]-w[0][0]>.96: w.popleft()
        if x[0]-w[0][0]<.88 or x[0]-last<.3 or x[9]<165 or min(y[8] for y in w)<1.5: continue
        v=[y for y in w if y[0]<=x[0]-.32]; V=[y[6] for y in v]; m=st.mean(V)
        if max(V)-min(V)>(.12 if m>2.9 else .06): continue
        F=[y[2] for y in v]; cl=st.mean(F)>14.3; last=x[0]
        if cl:
            if max(F)-min(F)<.1 and abs(v[-1][3])>.001: o.append((m,'CL',-st.mean(y[3]+y[4] for y in v),os.path.basename(os.path.dirname(f))[:5]))
        elif max(F)-min(F)<.3 and max(abs(y[3]) for y in v)<.01:
            wb=st.mean(y[1] for y in w if y[0]>=x[0]-.16)
            if 9.5<wb<15.5: o.append((m,'OL',100*(st.mean(F)/wb-1),os.path.basename(os.path.dirname(f))[:5]))
    return o
def curve(n='20.19e'):
    import defs,emu_editor_limits as M
    t=defs.load().get('MAF Sensor Scaling'); return list(t.axes[0].read(M.ROMS[n])),list(t.read(M.ROMS[n]))
def bump(X,Y,i):
    if i<2 or i>len(X)-3: return 0.
    a,b=i-2,i+2; q=(X[i]-X[a])/(X[b]-X[a]); return 100*(Y[i]/math.exp(math.log(Y[a])*(1-q)+math.log(Y[b])*q)-1)
def table():
    with Pool(8) as p: A=[x for v in p.map(read,sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)),1) for x in v]
    X,Y=curve(); C=defaultdict(lambda:{'OL':[],'CL':[]}); D=defaultdict(lambda:defaultdict(list))
    for m,k,e,d in A: i=min(range(len(X)),key=lambda i:abs(X[i]-m)); C[i][k].append(e); D[i][d].append(e)
    return X,Y,C,D
if __name__=='__main__':
    X,Y,C,D=table(); s=curve('stock')[1]
    print('volts, g/s in the tune, step to the next point in % per 0.1 V | bump of the tune, stock % | open loop error % (n) | closed loop error % (n) | open + closed by log folder')
    for i in range(len(X)):
        f=lambda v: '%+.1f (%d)'%(st.median(v),len(v)) if len(v)>7 else '- (%d)'%len(v)
        if C[i]['OL'] or C[i]['CL']: print('  %.3f %6.1f %5.1f | %+5.1f %+5.1f | %14s | %14s |'%(X[i],Y[i],100*math.log(Y[i+1]/Y[i])/(X[i+1]-X[i])/10 if i<len(X)-1 else 0,bump(X,Y,i),bump(X,s,i),f(C[i]['OL']),f(C[i]['CL'])),', '.join('%s %+.0f'%(d,st.median(v)) for d,v in D[i].items() if len(v)>7))
