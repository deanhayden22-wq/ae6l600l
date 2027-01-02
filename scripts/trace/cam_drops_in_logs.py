#!/usr/bin/env python3
"""Row 1712: has the logged cam ever fallen to rest with the pedal held and come back by itself?  That is the mark the other, hanging cam would leave (duty latch, item 140).  Raw logs, read only.   cam_drops_in_logs.py [workers]"""
import csv,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import leak_in_logs as K
def one(k):
    d,F=k; ev=[]; hrs=0.
    for f in F:
        last=None; held=0.; low=None; seen=False
        for q in csv.DictReader(open(f,errors='replace')):
            try: t,rpm,maf,ped,ect,cam=[float(q[c]) for c in('time','RPM','MAF','Accelerator','ECT','avcs')]
            except Exception: last=None; held=0; low=None; continue
            dt=t-last if last is not None else 0; last=t
            if not 0<dt<.5: held=0; low=None; seen=False; continue
            if ped<2 or ect<165 or rpm<1300: held=0; low=None; seen=False; continue
            held+=dt; hrs+=dt; load=60*maf/rpm
            if held>4 and cam>8:
                if low is not None and .5<t-low[0]<4: ev.append((d,os.path.basename(f),round(low[0],1),round(t-low[0],1),round(low[1]),round(low[2],2)))
                low=None; seen=True
            elif seen and cam<2 and low is None: low=(t,rpm,load)
    return d,hrs/3600,ev
def control():
    """a made-up log: 20 s of pedal at 18 degrees, the cam at 0 from 10.0 to 11.5 s"""
    import tempfile
    with tempfile.NamedTemporaryFile('w',suffix='.csv',delete=False) as h:
        h.write('time,RPM,MAF,Accelerator,ECT,avcs\n'); h.writelines('%.1f,2400,32,12,190,%g\n'%(i/10,0 if 100<=i<115 else 18) for i in range(200))
    try: return one(('made up',[h.name]))[2]
    finally: os.unlink(h.name)
if __name__=='__main__':
    c=control(); assert len(c)==1,c; print('control: the made-up drop is found,',c[0][3],'s long')
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 3) as p: R=p.map(one,K.files(),1)
    E=[e for r in R for e in r[2]]; print('%.1f h warm with the pedal down on %d days; the logged cam fell under 2 degrees and came back over 8 within 4 s: %d times'%(sum(r[1] for r in R),len(R),len(E)))
    for e in E[:40]: print(*e,sep=' | ')
