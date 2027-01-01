#!/usr/bin/env python3
"""Replay logged pedal presses through the ROM's tip-in timing pull (corrections item 224) and compare with logged timing.

    python3 scripts/trace/replay_tipin_timing_pull.py [LOGS_DIR]      (about 75 s, 8 processes)

A sample of 420 presses (seed 1) from every 20.19c / 20.19e log0*.csv.  A press: pedal at 0 for 10 rows, then above 0.3 for 32 rows, above
8 mph and 1000 rpm.  Log pull = timing falls 7 deg or more in one row within 0.72 s.  ROM pull = [805C] <= -7.
Assumptions: plate [62DC] = logged Throttle x 0.84; rpm, speed and plate are straight lines between 40 ms rows; gear from speed / rpm.
"""
import csv,glob,sys,struct,random,statistics as st,bisect
import os
HERE=os.path.dirname(os.path.abspath(__file__))
sys.path[:0]=[os.path.join(os.path.dirname(HERE)),HERE]
from multiprocessing import Pool
import emu_requested_torque as T
A=lambda a:0xFFFF0000|a
CH=(0x41EEE,0x4209A,0x42368,0x4248C,0x42506,0x429D2)
# Car logs are not in every working copy: use this copy's logs if it has any, else the main checkout's.
_L=[os.path.join(HERE,'..','..','logs'),os.path.expanduser('~/personal/ae6l600l/logs')]
R=(sys.argv[1] if len(sys.argv)>1 else next((d for d in _L if glob.glob(d+'/*20.19[ce]*/log0*.csv')),_L[0])).rstrip('/')+'/'
def mk():
    e=T.machine(T.REAL); e.init[:]=b'\x01'*len(e.init)
    for x in (0x317C,0x3190): e.stub(x,r0=0)
    return e
K=('time','RPM','Timing','Accelerator','MPH','FBKC','Throttle','ECT','IPW')
def load(f):
    D=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: D.append(tuple(float(r[k]) for k in K))
        except: pass
    return D
def presses(D):
    o=[]
    for i in range(12,len(D)-45):
        if D[i-1][3]<=0.3<D[i][3] and D[i][4]>8 and D[i][1]>1000 and all(d[3]<=0.3 for d in D[i-10:i]) and all(d[3]>0.3 for d in D[i:i+32]) and D[i+32][0]-D[i][0]<1.6: o.append(i)
    return o
def replay(D,i):
    e=mk(); w=lambda a,s,v:e.write(A(a),s,v); f=lambda a,v:e.write(A(a),4,T.f2b(v))
    t0=D[i][0]; seg=D[i-8:i+34]; ts=[d[0] for d in seg]
    f(0x73E8,1.0); w(0x65C0,1,0); w(0x65C5,1,1); w(0x6254,1,0); w(0x64F4,1,1); w(0x5E74,2,0); f(0x6350,(D[i][7]-32)/1.8)
    for a in(0x62FC,0x6344,0x6348): f(a,0.0)
    out=[]; t=t0-.28
    while t<t0+1.0:
        j=max(1,bisect.bisect_left(ts,t)); a,b=seg[j-1],seg[j]; u=(t-a[0])/(b[0]-a[0]) if b[0]>a[0] else 0
        I=lambda k:a[k]+(b[k]-a[k])*u
        rpm=I(1); v=I(4)*1.609344; q=v/(rpm/1000); g=1+sum(q>=x for x in(13.416,18.048,23.545,32.543))
        f(0x6624,rpm); f(0x65FC,v); w(0x6810,1,g); f(0x62DC,I(6)*.84); w(0x64F5,1,int(t<t0))
        for x in (0x1F5F2,)+CH: e.steps=0; e.call(x)
        out.append((t-t0,struct.unpack('>f',struct.pack('>I',e.read(A(0x805C),4)))[0])); t+=.008
    return out
def job(a):
    f,idx=a; D=load(f); r=[]
    for i in idx:
        p=replay(D,i); t0=D[i][0]; ob=None; W=D[i:i+22]
        for m in range(1,len(W)):
            if W[m-1][2]-W[m][2]>=7 and W[m][0]-t0<=.72: ob=W[m][0]-t0; depth=min(d[2] for d in W[m:m+3])-W[m-1][2]; break
        pr=next((t for t,v in p if v<=-7),None)
        r.append((f.split('logs/')[1],round(t0,2),pr,ob,min(v for t,v in p),depth if ob is not None else 0,W[0][1]))
    return r
if __name__=='__main__':
    random.seed(1); L=[(f,i) for d in glob.glob(R+'*20.19[ce]*') for f in glob.glob(d+'/log0*.csv') for i in presses(load(f))]
    print('presses',len(L)); s=random.sample(L,min(len(L),420)); by={}
    for f,i in s: by.setdefault(f,[]).append(i)
    jobs=[(f,ix[k:k+6]) for f,ix in by.items() for k in range(0,len(ix),6)]
    with Pool(8) as p: r=sum(p.imap_unordered(job,jobs),[])
    c=lambda a,b:sum((x[2] is not None)==a and (x[3] is not None)==b for x in r)
    print('n',len(r),'both',c(1,1),'replay only',c(1,0),'log only',c(0,1),'neither',c(0,0))
    d=[x[3]-x[2] for x in r if x[2] is not None and x[3] is not None]; print('log minus replay start s: median',st.median(d),'within 0.08:',sum(abs(x)<=.081 for x in d),len(d))
    B=[x for x in r if x[2] is not None and x[3] is not None]; print('depth log med',st.median(x[5] for x in B),'replay med',st.median(x[4] for x in B))
    print('log only',[x for x in r if x[2] is None and x[3] is not None][:8]); print('replay only',[x for x in r if x[3] is None and x[2] is not None][:8])
