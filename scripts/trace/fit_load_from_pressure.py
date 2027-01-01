#!/usr/bin/env python3
"""Row 459: without the air flow sensor load = pressure (mmHg absolute) x A - B, A at 0x0C312C and B at 0x0C3130 (item 646).  Which A and B fit this car's own logs best, and how far off is one straight line then?
Logs of 20.19 to 20.19f, same rows as load_without_airflow_in_logs.py.  Half of the logs give the numbers, the other half test them.  Needs the raw logs; no pass/fail checks.  Nothing in rom/ is changed."""
import csv,glob
from multiprocessing import Pool
LOGS='/home/dean/personal/ae6l600l/logs/*20.19*/log*.csv'
def one(f):
    o=[]; p=None
    with open(f,errors='replace') as h:
        rd=csv.DictReader(h)
        if not {'MAP','ATM(psi)'}<=set(rd.fieldnames or ()): return o
        for r in rd:
            try: t,rpm,maf,b,acc,ect=[float(r[k]) for k in('time','RPM','MAF','MAP','Accelerator','ECT')]
            except (TypeError,ValueError,KeyError): continue
            if p and 0<t-p[0]<.5 and abs(rpm-p[1])<60 and abs(b-p[2])<.5 and acc>3 and ect>160 and rpm>1400 and 60*maf/rpm>.3: o.append((b*51.715,60*maf/rpm,rpm))
            p=(t,rpm,b)
    return o
def fit(R):
    """line with the smallest relative error, every load step of 0.25 counting alike"""
    n={}; 
    for p,l,_ in R: n[int(l*4)]=n.get(int(l*4),0)+1
    a=b=c=d=e=0.
    for p,l,_ in R:
        w=1/n[int(l*4)]/l/l; a+=w; b+=w*p; c+=w*p*p; d+=w*l; e+=w*p*l
    k=(a*e-b*d)/(a*c-b*b); return k,-(d-k*b)/a
def show(R,A,B):
    G={}
    for p,l,r in R: G.setdefault((min(4,int(l/.5)),r>=4000),[]).append((A*p-B)/l-1)
    for i in range(5): print('    load %.1f %s | '%(i*.5,'to %.1f'%(i*.5+.5) if i<4 else 'and up')+' | '.join('%s 4000 rpm: %+3.0f %% (%+.0f..%+.0f) %d'%(('under','from')[h],*(100*sorted(G[i,h])[int(len(G[i,h])*q)] for q in(.5,.1,.9)),len(G[i,h])) for h in(False,True) if len(G.get((i,h),()))>=30))
if __name__=='__main__':
    F=sorted(glob.glob(LOGS))
    with Pool(8) as p: O=p.map(one,F,2)
    a,b=[x for o in O[::2] for x in o],[x for o in O[1::2] for x in o]; print(len(F),'logs,',len(a),'rows to fit,',len(b),'rows to test')
    A,B=fit(a); print('best line: A = %.6f, B = %.4f   (in the ROM 0.001751, 0.0834)'%(A,B)); print('  stock numbers on the test half'); show(b,.001751,.0834); print('  best line on the test half'); show(b,A,B)
    print('  other half fitted:','A = %.6f, B = %.4f'%fit(b))
