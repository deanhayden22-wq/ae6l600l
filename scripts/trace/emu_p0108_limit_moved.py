#!/usr/bin/env python3
"""Row 357: the limits of P0108 (volts 0x0D8A88, wait 0x0D8A39) and of the boost cut (0x0D2560, wait 0x0CBC0D) moved in copies of 20.19e in memory whose "Target Boost" asks for 22 psi: does a good pull run without code and cut, and is a stuck wastegate still caught?
Pull in 3rd with the turbo model and the cut model (30 psi/s) of emu_boost_cut_that_works.py; the sensor volts come from the boost, up to 5 V.  Nothing in rom/ is changed."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import desc_types,defs,emu_boost_cut_that_works as C,rom_checksum
M,W,PSI,ATM,at=C.M,C.W,C.PSI,C.ATM,C.at
def copy(volts,pw,lim,cw,tgt):
    r=bytearray(M.ROMS['20.19e']); t=defs.load().get('Target Boost_'); v=t.read(r); n=len(v[0]); w=t.byte_length//t.n_cells; raw=lambda i,j:int.from_bytes(r[t.address+w*(i*n+j):t.address+w*(i*n+j)+w],'big')
    P=[(raw(i,j),v[i][j]) for i in range(len(v)) for j in range(n)]; a,b=min(P),max(P); k=(b[1]-a[1])/(b[0]-a[0])
    if tgt:
        for i in range(len(v)):
            for j in range(n):
                if v[i][j]>=17.9: x=t.address+w*(i*n+j); r[x:x+w]=round(raw(i,j)+(tgt-v[i][j])/k).to_bytes(w,'big')
    if volts: struct.pack_into('>H',r,0xD8A88,round(struct.unpack_from('>H',r,0xD8A88)[0]*volts/4.47402952269))
    r[0xD8A39]=pw
    if lim: k,b=desc_types.scaling(r,0xADA24)[:2]; C.cells(r,'Boost Limit (Fuel Cut)_',lambda v:min(v,((lim+ATM)*PSI-b)/k)); r[0xCBC0D]=cw
    return bytes(rom_checksum.fix(r))
def pull(k):
    spec,fault,(hold,slope,tau),fall=k; c=W.Car('20.19e',dict(rpm=3000.,pedal=1.15,map=500.,maf=1.75,speed=60.),gear=3,rom=copy(*spec),force={**C.HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in C.HEALTHY_NET]; c.drive(15000)
    s=dict(p=0.,rpm=3000.); d=[75.]; L=[]; t0=c.t; o=[0,0]
    def f(_,t):
        if t%4: return
        if not t%12: d.append(c.f(0x5C98)); d[:]=d[-7:]; s['rpm']=min(6000.,s['rpm']+6.6)
        off=c.u16(0x7D80)==0xFFFF; o[1]+=off and not o[0]; o[0]=off; goal=at(C.HOLD,s['rpm'])+hold+slope*(d[0]-60)+(99 if fault else 0)
        s['p']+=(-fall if off else max(-30.,min(at(C.RISE,s['rpm']),(goal-s['p'])/tau)))*.004; p=s['p']=max(0.,min(45.,s['p']))
        c.state(dict(rpm=s['rpm'],pedal=4.4,map=min((p+ATM),41.7)*PSI,maf=C.volts('20.19e',min(430.,.095*(p+ATM)*s['rpm']/60)),speed=20*s['rpm']/1000)); L.append(((t-t0)/1000,p,c.b(0x9707),c.f(0x5C98),c.f(0x5CA4)/PSI))
    c.drive(5500,f); return k,round(max(x[1] for x in L),1),round(max(x[4] for x in L),1),o[1],next((round(x[0],2) for x in L if x[2]==1),None),sorted({q for t,q in c.said(t0)}),dict(c.e.bad)
def wire(spec):
    """idle, then the sensor wire at 5 V"""
    c=W.Car('20.19e',dict(rpm=900.,pedal=.9,map=250.,maf=1.4,speed=0.),rom=copy(*spec),force={**C.HEALTHY_NET,0x6354:90.}); [c.e.put(x,1,0) for x in C.HEALTHY_NET]; c.drive(12000); t0=c.t; c.state(dict(rpm=900.,pedal=.9,map=41.7*PSI,maf=1.4,speed=0.)); c.drive(4000); return spec,sorted({q for t,q in c.said(t0)}),[round(t/1000,2) for t,q in c.said(t0) if q=='P0108'][:1]
def job(j): return j[0](j[1])
S=((0,8,0,63,22.),(4.7,8,0,63,22.),(4.7,8,23.5,5,22.),(4.8,8,24.,5,22.),(0,31,23.5,5,22.),(0,31,23.5,16,22.),(4.8,31,24.,16,22.))
if __name__=='__main__':
    K=[(s,0,t,30) for s in S for t in C.TURBOS[:3]]+[(s,1,C.TURBOS[0],f) for s in S for f in(15,30)]
    with Pool(9) as p: Z=p.map(job,[(pull,k) for k in K]+[(wire,x) for x in S[:1]+S[2:4]],1); R=Z[:len(K)]; WI=Z[len(K):]
    print('P0108 volts (0 = 4.47), wait x 64 ms; cut limit psi (0 = 25.6), wait x 32 ms; target psi | stuck wastegate, turbo or psi/s while cut | highest boost, highest target, cuts, P0108 at s, codes')
    for k,*r in R: print('  ',*k[0],'|',k[1],k[2] if not k[1] else k[3],'|',*r[:5],r[5] or '')
    print('sensor wire at 5 V, idle: codes, P0108 after s',*WI)
    ok=[]; V=lambda s,f:[r for k,*r in R if k[0]==s and k[1]==f]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('U0',not any(r[5] for k,*r in R),'every function ran')
    say('U1',sum(r[3] is not None for r in V(S[0],0))==2,'limits as flashed, target 22 psi: P0108 in 2 of 3 good pulls')
    g=V(S[2],0)+V(S[3],0); say('U2',not any(r[2] or r[4] for r in g),'P0108 at 4.7 or 4.8 V, cut at 23.5 or 24 psi with wait 5: no cut and no code in 6 good pulls, highest boost %.1f'%max(r[0] for r in g))
    b=V(S[2],1)+V(S[3],1); say('U3',all(r[2] and r[3] is None and r[0]<29 for r in b),'the same with a stuck wastegate: cut every time, highest boost %.1f to %.1f'%(min(r[0] for r in b),max(r[0] for r in b)))
    say('U4',all(r[3] is not None and not r[2] for r in V(S[1],1)),'only the volts moved: a stuck wastegate is still not caught')
    say('U5',min(r[0] for r in V(S[5],1)+V(S[6],1))>35,'wait 16 (0.5 s) lets boost go to %.0f psi or more'%min(r[0] for r in V(S[5],1)+V(S[6],1)))
    say('U6',all('P0108' in x[1] for x in WI),'a sensor wire at 5 V still sets P0108 in every copy')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
