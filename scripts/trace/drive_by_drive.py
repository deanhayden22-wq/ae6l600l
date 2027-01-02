#!/usr/bin/env python3
"""Rows 557 to 561, from the raw logs (not in the repo), one line per drive day.
drive_by_drive.py idle     warm idle in neutral: throttle, airflow, trims, intake air
drive_by_drive.py duty     boost over outside pressure per % duty against the middle of all drives at the same rpm
drive_by_drive.py outside  logged pressure against logged outside pressure, engine stopped and at wide throttle under 2200 rpm
drive_by_drive.py front    wideband against the logged front sensor in closed loop, steady, 24 to 33 g/s
drive_by_drive.py warm     warm-up from under 110 F to 160 F: seconds and grams of air"""
import collections,csv,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import leak_in_logs as K
def rows(f,cols):
    for q in csv.DictReader(open(f,errors='replace')):
        try: yield [float(q[c]) for c in cols]
        except Exception: yield None
def one(k):
    w,d,F=k; o=collections.defaultdict(list)
    for f in F:
        last=None; w0=None; air=0.
        for r in rows(f,('time','RPM','MPH','MAF','Throttle','Accelerator','AFC','AFL','CL/OL','ECT','IAT','MAP','ATM(psi)','wgdc','wbo2','AFR')):
            if r is None: last=None; continue
            t,rpm,v,g,thr,ped,a,l,cl,e,i,mp,atm,wg,wb,afr=r; dt=t-last[0] if last else 0; st_=last and 0<dt<.3 and abs(rpm-last[1])<40 and abs(mp-last[2])<.3
            if w=='idle' and st_ and e>165 and v<1 and ped<.5 and 500<rpm<1000: o['low' if g<4.3 else 'high'].append((thr,g,a+l if cl==8 else None,i,mp))
            if w=='duty' and last and 0<dt<.3 and abs(rpm-last[1])<80 and abs(mp-last[2])<.3 and mp-atm>6 and wg>15 and e>160: o[round(rpm/500)*500].append((mp-atm)/wg)
            if w=='outside':
                if rpm<50: o['stopped'].append(mp-atm)
                if thr>80 and 1200<rpm<2200 and mp-atm<1: o['open'].append(mp-atm)
                o['atm'].append(atm)
            if w=='front' and st_ and cl==8 and e>165 and 24<=g<33 and 9<wb<20: o['wb'].append(wb); o['afr'].append(afr); o['d'].append(wb-afr)
            if w=='warm':
                if w0 is None and e<110 and rpm>500: w0=t; air=0.; e0=e; i0=i
                if w0 is not None and 0<dt<2: air+=g*dt
                if w0 is not None and e>=160: o['w'].append((e0,i0,t-w0,air,air/max(1,t-w0))); w0=None
            last=(t,rpm,mp)
    return d,dict(o)
if __name__=='__main__':
    w=sys.argv[1]; J=[(w,d,F) for d,F in K.files()]
    with Pool(4) as p: R=p.map(one,J,1)
    med=lambda x:st.median(x) if x else float('nan')
    if w=='idle':
        print('drive | airflow under 4.3 g/s: rows, throttle %, g/s, AFC + AFL, pressure psi absolute, intake air F | 4.3 g/s and more: rows, throttle, g/s')
        for d,o in R:
            x,y=o.get('low',[]),o.get('high',[])
            if len(x)+len(y)>200: print(d,'|','%d, %.1f, %.2f, %+.1f, %.1f, %.0f'%(len(x),med([q[0] for q in x]),med([q[1] for q in x]),med([q[2] for q in x if q[2] is not None]),med([q[4] for q in x]),med([q[3] for q in x])) if len(x)>100 else '-','|','%d, %.1f, %.2f'%(len(y),med([q[0] for q in y]),med([q[1] for q in y])) if len(y)>100 else '-')
    if w=='duty':
        m=collections.defaultdict(list); [m[k].append(med(v)) for _,o in R for k,v in o.items() if len(v)>=15]; m={k:med(v) for k,v in m.items() if len(v)>=4}; print('middle psi per % duty by rpm:',{k:round(v,3) for k,v in sorted(m.items())}); print('drive | against the middle %, by rpm | middle')
        for d,o in R:
            x={k:100*(med(v)/m[k]-1) for k,v in sorted(o.items()) if k in m and len(v)>=15}
            if x: print(d,'|',', '.join('%d: %+.0f'%y for y in x.items()),'| %+.0f (%d rows)'%(med(list(x.values())),sum(len(o[k]) for k in x)))
    if w=='outside':
        print('drive | engine stopped: rows, pressure minus outside psi | wide open under 2200 rpm: rows, minus outside | outside psi')
        for d,o in R:
            x,y=o.get('stopped',[]),o.get('open',[])
            if x or y: print(d,'| %d, %+.2f | %d, %+.2f | %.2f'%(len(x),med(x),len(y),med(y),med(o['atm'])))
    if w=='front':
        print('drive | rows | wideband, front sensor, difference AFR')
        for d,o in R:
            if len(o.get('d',[]))>=100: print(d,'| %d | %.2f, %.2f, %+.2f'%(len(o['d']),med(o['wb']),med(o['afr']),med(o['d'])))
    if w=='warm':
        print('drive | start coolant F, intake air F, seconds to 160 F, grams of air, g/s')
        for d,o in R:
            for x in o.get('w',[]): print(d,'| %.0f, %.0f, %.0f, %.0f, %.1f'%x)
