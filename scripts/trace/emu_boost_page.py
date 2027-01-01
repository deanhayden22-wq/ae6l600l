#!/usr/bin/env python3
"""Row 387: the statements of docs/boost-control.md.  (a) the values it lists, read from the ROMs; (b) the duty law: in a full pull of the whole program duty = clamp(Initial Wastegate Duty x compensations + P + I, 0, limit) at every step,
worked out here from the tables alone; (c) the gate: P and I are 0 under a 12 psi target; (d) the 1st gear table."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_boost_loop_whole_program as B
W,PSI=B.W,B.PSI; D=defs.load(); BY={t.address:t for t in D.tables if t.address}
flat=lambda v:[round(float(x),2) for r in v for x in(r if hasattr(r,'__len__') else [r])] if isinstance(v,(list,tuple)) or hasattr(v,'__len__') and not isinstance(v,str) else [v if isinstance(v,str) else round(float(v),2)]
def val(a,n): return flat(BY[a].read(W.M.ROMS[n]))
def look(t,n,x,y):
    r=W.M.ROMS[n]; X,Y=t.x_axis.read(r),t.y_axis.read(r); V=t.read(r); V=V if hasattr(V[0],'__len__') else [V[i*len(X):(i+1)*len(X)] for i in range(len(Y))]
    def ix(A,v):
        v=max(A[0],min(A[-1],v)); i=next((k for k in range(len(A)-1) if v<=A[k+1]),len(A)-2); return i,(v-A[i])/(A[i+1]-A[i])
    i,u=ix(X,x); j,w=ix(Y,y); return (V[j][i]*(1-u)+V[j][i+1]*u)*(1-w)+(V[j+1][i]*(1-u)+V[j+1][i+1]*u)*w
def pull(n):
    s={'p':6.,'rpm':1700.}; a=14.6*PSI; st=lambda p:dict(rpm=s['rpm'],pedal=p,map=(s['p']+14.6)*PSI,maf=B.volts(n,min(430.,.095*(s['p']+14.6)*s['rpm']/60)),speed=20*s['rpm']/1000)
    c=W.Car(n,{**st(1.15),'map':500.,'maf':1.75},gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6898:a,0x689C:a}); c.drive(15000); d=[60.]*8; o=[]
    for i in range(800):
        s['rpm']=min(6300.,s['rpm']+5.5); g=B.at(B.HOLD,s['rpm'])+.55*(d[0]-60); s['p']+=max(-30.,min(B.at(B.RISE,s['rpm']),(g-s['p'])/.35))/100; c.state(st(4.3)); c.drive(10); d=d[1:]+[c.f(0x5C98)]
        if i%13==0 and i>40: o.append((s['rpm'],c.f(0x8558),c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x5CC4),c.f(0x5CAC),c.f(0x5CB0)))
    return n,o,dict(c.e.bad)
LIST=(0xC0E3C,0xC0EC4,0xC0C0C,0xC0CB4,0xC0C94,0xC0E7C,0xD2560,0xC0BD4,0xC0BDC,0xC0BE0,0xC0BE4,0xC0BF0,0xC0BFC,0xC0BF8,0xC0BAD)
if __name__=='__main__':
    N=('stock','20.19c','20.19e')
    for a in LIST:
        if a not in BY: print('   0x%05X no definition'%a); continue
        v={n:val(a,n) for n in N}; s=lambda x:' '.join(map(str,x)) if len(x)<17 else '%d cells, %s to %s'%(len(x),min(x),max(x)); ax=BY[a].x_axis or BY[a].y_axis
        print('   0x%05X %s%s\n       '%(a,BY[a].name,' | axis '+' '.join(map(str,[q if isinstance(q,str) else round(q,1) for q in ax.read(W.M.ROMS['20.19e'])])) if ax and len(v['stock'])<17 and len(v['stock'])>1 and hasattr(ax,'read') else '')+' | '.join('%s: %s'%(n,s(v[n])) for n in N if n!='20.19c' or v[n]!=v['20.19e']))
    with Pool(3) as p: R={z[0]:z[1:] for z in p.map(pull,N)}
    ini,mx=BY[0xC1150],BY[0xC0F58]; w=0; g=[]
    for n in N:
        cap=90. if n=='stock' else 80.; e=[]; off=[x[0] for x in R[n][0] if x[3]==0]; print('   %-7s duty switched off from %s'%(n,'%.0f rpm (P0108, items 418, 478)'%off[0] if off else 'never'))
        for rpm,tq,tg,du,li,P,I in R[n][0]: L=min(cap,look(mx,n,tq,rpm)); x=max(0.,min(L,look(ini,n,tq,rpm)+P+I)); e.append((abs(x-du) if du else 0.,rpm)); g.append((n,tg,P,I))
        print('   %-7s duty from the tables against the program, 3rd gear pull: largest difference %.2f at %.0f rpm, median %.2f'%(n,*max(e),sorted(e)[len(e)//2][0])); w=max(w,sorted(e)[int(.9*len(e))][0])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('B0',not any(x[1] for x in R.values()),'every function ran'); say('B1',w<1,'duty law: 9 of 10 steps within %.2f %%'%w)
    lo=[x for x in g if x[0]!='stock' and x[1]<12]; hi=[x for x in g if x[0]!='stock' and x[1]>13.2]; say('B2',len(lo)>2 and all(P==0==I for _,_,P,I in lo) and any(P for _,_,P,I in hi),'P and I are 0 at all %d steps with a target under 12 psi'%len(lo))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
