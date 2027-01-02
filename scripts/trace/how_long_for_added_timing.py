#!/usr/bin/env python3
"""Row 449: how long the part pedal drive of 20.19g must last before "no knock" means something.  Knock incidents per minute in and next to the added zone in the raw logs of 20.18a to 20.19f, and the minutes without an incident that rule out a given rate (chance of a wrong "safe": 10 %)."""
import csv,math,os,re,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import added_timing_zone_in_logs as A
def one(f):
    o=defaultdict(lambda:[0.,0]); p=None; last={}
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd)
        try: ix=[hd.index(k) for k in A.K]
        except ValueError: return {}
        for r in rd:
            try: x=[float(r[i]) for i in ix]
            except (ValueError,IndexError): continue
            dt=x[0]-p[0] if p else 9
            if 0<dt<.5 and x[7]>160 and x[4]>3:
                z=[]
                if A.at(x[1],x[2])>.3 and 3800<x[1]<5400 and 1.35<x[2]<2.15: z.append('added zone')
                if 3900<=x[1]<=5300: z.append('3900-5300 rpm, load %.1f-%.1f'%((math.floor(x[2]/.3)*.3,)+(math.floor(x[2]/.3)*.3+.3,)))
                if 3000<=x[1]<3900 and 1.4<=x[2]<=2.1: z.append('3000-3900 rpm, load 1.4-2.1')
                st=p[5]-x[5]>.2 or .95<p[6]-x[6]<1.05
                for k in z:
                    o[k][0]+=dt
                    if st and x[0]-last.get(k,-9)>3: o[k][1]+=1; last[k]=x[0]
            p=x
    return {k:tuple(v) for k,v in o.items()}
if __name__=='__main__':
    G=defaultdict(lambda:[0.,0])
    with Pool(9) as p:
        for o in p.imap_unordered(one,A.files(),1):
            for k,(s,n) in o.items(): G[k][0]+=s; G[k][1]+=n
    for k in sorted(G): s,n=G[k]; print('%-34s %7.1f min, %3d incidents, %s'%(k,s/60,n,'%.2f a minute'%(n/s*60) if n else 'so under %.1f a minute'%(2.303/(s/60))))
    print('minutes without an incident that rule out a rate:',', '.join('%.2f a minute: %.1f'%(r,2.303/r) for r in(.29,.5,1.,2.,4.)))
    z=G['added zone'][0]/60; print('one stay in the zone lasts 0.3 s (middle); a held stay of 3 s gives 0.05 min: 1 minute = 20 such stays; the zone so far %.2f min'%z)
