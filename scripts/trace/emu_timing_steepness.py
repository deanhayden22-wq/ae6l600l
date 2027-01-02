#!/usr/bin/env python3
"""Row 487: where does the FINISHED timing change fastest with load or rpm?  Whole program, warm (coolant 90, intake air 25 C), no knock, IAM 1: load swept slowly at each rpm (0.3 to 2.8 in 25 s), final timing [7E90] read against the ECU's load [63F8].  stock, 20.19e, 20.19g.
Steepness along load = degrees per 0.1 load over a window of 0.1;  along rpm = degrees per 100 rpm between rows 200 rpm apart at the same load.  Use = seconds in the logs at that place (nearest 200 rpm, 0.1 load)."""
import json,os,re,sys,csv
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_tables_move_more as M,cells_used_in_logs as C
K,W=M.K,M.W; RPM=range(1600,6201,200); FILES=('stock','20.19e','20.19g'); LD=[round(.4+.1*i,1) for i in range(23)]
def run(k):
    n,r=k; st=lambda l:dict(rpm=float(r),speed=r*.03,pedal=1.3 if l<.9 else 2. if l<1.5 else 4.4,map=min(1750.,100+l*640),maf=K.volts(n,r/60*l)); c=W.Car(n,st(.3),gear=4,force={**M.WARM,0x6364:25.,0x36E8:None} if 0 else {**M.WARM,0x6364:25.}); c.drive(6000); R=[]
    for i in range(500): c.state(st(.3+2.5*i/500)); c.drive(50); R.append((c.f(0x63F8),c.f(0x7E90)))
    R.sort(); o={}
    for l in LD:
        j=next((j for j in range(1,len(R)) if R[j][0]>=l),None)
        if j: a,b=R[j-1],R[j]; o[l]=b[1] if b[0]==a[0] else a[1]+(b[1]-a[1])*(l-a[0])/(b[0]-a[0])
    return k,o
def use(f):
    v='20.19'+re.search(r'20\.19([cef])',f)[1]; c=C.DF.get(C.COMP); CX,CY=C.A(C.COMP,v); cz=c.read(C.ROM[v]); o=defaultdict(float); last=None
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd)
        try: ix=[hd.index(k) for k in('time','RPM','MAP','ECT')]; il=hd.index('load') if 'load' in hd else None; im=hd.index('MAF')
        except ValueError: return o
        for r in rd:
            try: t,rpm,mp,ect=[float(r[i]) for i in ix]; ld=float(r[il]) if il is not None else float(r[im])*60/max(rpm,1)
            except (ValueError,IndexError): last=None; continue
            dt=t-last if last is not None else 0; last=t
            if ect>=160 and 0<dt<.3: o[round(rpm/200)*200,round(ld*(1+C.two(cz,CX,CY,mp-14.7,rpm)/100),1)]+=dt
    return o
if __name__=='__main__':
    with Pool(5) as p: T=dict(p.imap_unordered(run,[(n,r) for n in FILES for r in RPM],1)); U=defaultdict(float); [U.__setitem__(k,U[k]+s) for o in p.map(use,C.files(),1) for k,s in o.items()]
    for n in FILES:
        A=[]; B=[]
        for r in RPM:
            t=T[n,r]
            for l in LD[:-1]:
                if l in t and round(l+.1,1) in t: A.append((t[round(l+.1,1)]-t[l],r,l))
                if (n,r+200) in T and l in t and l in T[n,r+200]: B.append(((T[n,r+200][l]-t[l])/2,r,l))
        u=lambda r,l:U[r,round(l,1)]
        print('%s: steepest along load, degrees per 0.1 load'%n); [print('   %+.1f  %d rpm, load %.1f to %.1f, %.0f s in the logs'%(d,r,l,l+.1,u(r,l)+u(r,l+.1))) for d,r,l in sorted(A,key=lambda z:-abs(z[0]))[:6]]
        print('   of the places with 20 s or more in the logs:'); [print('   %+.1f  %d rpm, load %.1f to %.1f, %.0f s'%(d,r,l,l+.1,u(r,l)+u(r,l+.1))) for d,r,l in sorted([a for a in A if u(a[1],a[2])+u(a[1],a[2]+.1)>=20],key=lambda z:-abs(z[0]))[:8]]
        print('%s: steepest along rpm, degrees per 100 rpm'%n); [print('   %+.1f  %d to %d rpm, load %.1f, %.0f s'%(d,r,r+200,l,u(r,l)+u(r+200,l))) for d,r,l in sorted([a for a in B if u(a[1],a[2])+u(a[1]+200,a[2])>=20],key=lambda z:-abs(z[0]))[:6]]
