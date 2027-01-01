#!/usr/bin/env python3
"""Row 312: what full pedal reaches in each gear in the 20.19c / 20.19e raw logs (logs not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'
def rows():
    seen=set()
    for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
        n='20.19c' if '20.19c' in f else '20.19e'
        for r in csv.DictReader(open(f,errors='replace')):
            try: x=dict(zip(('t','rpm','mph','map','atm','tgt','tq','duty','tim','maf','ped','fbkc','thr'),[float(r[k]) for k in('time','RPM','MPH','MAP','ATM(psi)','Trgt_Boost','RQTQ','wgdc','Timing','MAF','Accelerator','FBKC','Throttle')]))
            except Exception: continue
            k=(x['t'],x['rpm'],x['maf'])
            if k in seen: continue
            seen.add(k); x['f']=f; yield n,x
def gear(x):
    k=x['mph']*1609.344/max(1,x['rpm']); g=min((8.5,1),(14.8,2),(19.6,3),(26.5,4),(34.5,5),key=lambda q:abs(q[0]-k)/q[0]); return g[1] if abs(g[0]-k)/g[0]<.08 else 0
if __name__=='__main__':
    D={}; run={}
    for n,x in rows():
        if x['tq']>335 and x['mph']>3 and gear(x): D.setdefault((n,gear(x),int(x['rpm']//500*500)),[]).append(x)
    print('rom, gear, rpm from | rows | boost middle, highest | target | torque request | duty | timing | MAF')
    for k in sorted(D):
        v=D[k]
        if len(v)>4: m=lambda q:round(st.median(y[q] for y in v),1); print('  ',*k,'|',len(v),'| %.1f %.1f'%(st.median(y['map']-y['atm'] for y in v),max(y['map']-y['atm'] for y in v)),'|',m('tgt'),'|',m('tq'),'|',m('duty'),'|',m('tim'),'|',m('maf'))
