#!/usr/bin/env python3
"""The state of the car at the operating points it uses most: middle values of the logged channels for a given rpm / load cell of the base timing map (raw logs of 20.19c, e, f; warm)."""
import csv,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
PT=((800,.27),(2200,.27),(2200,.5),(2600,.27),(2600,.5),(3000,.5),(3000,.94),(3300,.94),(3300,1.2))
def one(f):
    v='20.19'+re.search(r'20\.19([cef])',f)[1]; c=C.DF.get(C.COMP); CX,CY=C.A(C.COMP,v); cz=c.read(C.ROM[v]); o={}
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd); g=lambda k:next((i for i,x in enumerate(hd) if x.lower().startswith(k)),None); N=('rpm','map','accelerator','rqtq','throttle','ect','maf(v)','timing','vehicle','iat'); ix=[g(k) for k in N]; il=next((i for i,x in enumerate(hd) if x=='load'),None); im=next((i for i,x in enumerate(hd) if x=='MAF'),None)
        for r in rd:
            try: x=[float(r[i]) if i is not None else float('nan') for i in ix]; ld=float(r[il]) if il is not None else float(r[im])*60/max(x[0],1)
            except (ValueError,IndexError,TypeError): continue
            if x[5]<160 or x[0]<500: continue
            ld*=1+C.two(cz,CX,CY,x[1]-14.7,x[0])/100
            for p in PT:
                if abs(x[0]-p[0])<100 and abs(ld-p[1])<.06: o.setdefault(p,[]).append([ld]+x)
    return o
def points():
    with Pool(4) as p: O=p.map(one,C.files(),1)
    R={}
    for o in O:
        for k,v in o.items(): R.setdefault(k,[]).extend(v)
    med=lambda q:sorted(q)[len(q)//2]; return {k:dict(zip(('load','rpm','map','pedal','torque','plate','ect','maf','timing','speed','iat'),[med([x[i] for x in v]) for i in range(11)]),rows=len(v)) for k,v in R.items()}
if __name__=='__main__':
    for k,d in sorted(points().items()): print(k,{a:round(b,2) for a,b in d.items()})
