#!/usr/bin/env python3
"""Row 454: if the air flow sensor is lost the program takes load = pressure (mmHg absolute) x 0.001751 - 0.0834.  How far is that from the logged load in the raw logs of 20.19 to 20.19f?  Steady warm rows with the pedal down."""
import csv,glob,os,sys
from collections import defaultdict
from multiprocessing import Pool
LOGS='/home/dean/personal/ae6l600l/logs/*20.19*/log*.csv'
def one(f):
    o=defaultdict(list); p=None
    with open(f,errors='replace') as h:
        rd=csv.DictReader(h); key='MAP' if {'MAP','ATM(psi)'}<=set(rd.fieldnames or ()) else None
        if not key: return {}
        for r in rd:
            try: t,rpm,maf,b,acc,ect=[float(r[k]) for k in('time','RPM','MAF',key,'Accelerator','ECT')]
            except (TypeError,ValueError,KeyError): continue
            if p and 0<t-p[0]<.5 and abs(rpm-p[1])<60 and abs(b-p[2])<.5 and acc>3 and ect>160 and rpm>1400:
                l=60*maf/rpm; q=b*51.715; est=q*.001751-.0834
                if l>.3: o[('%.1f to %.1f'%(int(l/.5)*.5,int(l/.5)*.5+.5),int(rpm//1000))].append(est/l-1)
            p=(t,rpm,b)
    return dict(o)
if __name__=='__main__':
    G=defaultdict(list); F=glob.glob(LOGS)
    with Pool(8) as p:
        for o in p.imap_unordered(one,F,2):
            for k,v in o.items(): G[k]+=v
    print(len(F),'logs; load worked out from pressure against logged load, middle (and the middle 80 %), rows; MAP = psi absolute'); R=sorted({k[1] for k in G})
    for l in sorted({k[0] for k in G}): print('  load %s |'%l,' | '.join('%d000: %+3.0f %% (%+.0f..%+.0f) %d'%(r,*(100*sorted(G[l,r])[int(len(G[l,r])*q)] for q in(.5,.1,.9)),len(G[l,r])) for r in R if len(G.get((l,r),()))>40))
