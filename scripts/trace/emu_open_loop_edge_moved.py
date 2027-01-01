#!/usr/bin/env python3
"""Row 307: the open loop map in use (0x0AD674, data 0x0CFD30) with its cells at load 1.0 and under, up to 4000 rpm, set to no enrichment in a copy: the new edge, highway driving replayed from the log, and rolling into full pedal.
Highway pieces: the 3 windows of 100 s with the most hops to open loop in the 20.19e logs (logs not in the repo; path in L)."""
import csv,glob,os,sys,struct
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum,log_replay as LR,whole_car as W
from emu_cold_engine_pull import st
L='/home/dean/personal/ae6l600l/logs/'; NX,NY,DATA=17,18,0xCFD30
def rom(edit,n='20.19e'):
    r=bytearray(M.ROMS[n]); f=lambda p,k:struct.unpack('>%df'%k,r[p:p+4*k]); X=f(0xCFCA4,NX); Y=f(0xCFCE8,NY)
    if not edit: return bytes(r)
    for y in range(NY):
        for x in range(NX):
            if X[x]<=1.01 and Y[y]<=4001: r[DATA+y*NX+x]=0
    return bytes(rom_checksum.fix(r))
def grid(n='20.19e'):
    r=M.ROMS[n]; s,b=struct.unpack('>ff',r[0xAD674+20:0xAD674+28]); f=lambda p,k:struct.unpack('>%df'%k,r[p:p+4*k]); return f(0xCFCA4,NX),f(0xCFCE8,NY),[[r[DATA+y*NX+x]*s+b for x in range(NX)] for y in range(NY)]
def edge(k):
    e,rpm=k; c=W.Car('20.19e',st('20.19e',rpm,.6,1.6,rpm/30),rom=rom(e),force={0x6354:90.}); c.drive(45000); t0=c.t; o=[None,None]; q=[]
    def f(_,t):
        s=(t-t0)/1000
        if t%20==0: c.state(st('20.19e',rpm,.6+.05*s,1.6,rpm/30))
        if o[0] is None and s>1 and c.f(0x798C)>0: o[0]=round(c.f(0x63F8),2)
        if t%2000==0: q.append(round(14.7/c.f(0x7310),2))
    c.drive(20000,f); return k,o[0],q
def pieces():
    P=[]
    for f in sorted(glob.glob(L+'*20.19e*/log0*.csv')):
        R=LR.load(f); i=0
        while i+2500<len(R):
            w=R[i:i+2500]; ok=len(w)==2500 and w[-1]['time']-w[0]['time']<110 and min(x['MPH'] for x in w)>55 and min(x['ECT'] for x in w)>170
            if ok: P.append((sum(a['CL/OL']==8 and b['CL/OL']>9 for a,b in zip(w,w[1:])),f,i))
            i+=2500 if ok else 500
    P.sort(reverse=True); return P[:3]
def drive(k):
    e,f,i=k; rows=LR.load(f,i,2500); o=dict(n=0,open=0,hops=0,fuel=0.,air=0.,logopen=0,tim=[],duty=[],trq=[]); was=0
    for r in rows: r.setdefault('load',60*r['MAF']/max(1,r['RPM'])); r.setdefault('mrp',r['MAP']-r['ATM(psi)'])
    R=None
    for j,(r,x,R) in enumerate(LR.replay('20.19e',rows,trims=True,rom=rom(e))):
        op=R.e.f(0x798C)>0; o['n']+=1; o['open']+=op; o['hops']+=op and not was; was=op; o['logopen']+=r['CL/OL']>9; o['fuel']+=max(0,x['IPW']-.8)*r['RPM']; o['tim'].append(x['Timing']); o['duty'].append(x['wgdc']); o['trq'].append(x['RQTQ'])
    return k,o
def roll(k):
    """load 0.6 to 2.6 in `ms` at 3000 rpm: commanded mixture every 10 ms, and timing, target, duty, plate at the end"""
    e,ms=k; c=W.Car('20.19e',st('20.19e',3000.,.6,1.6,70),rom=rom(e),force={0x6354:90.,0x971C:0,0x9704:0}); c.drive(45000); t0=c.t; q=[]
    def f(_,t):
        s=min(1.,(t-t0)/ms)
        if t%10==0: c.state(st('20.19e',3000.,.6+2.*s,1.6+2.8*s,70)); q.append(14.7/c.f(0x7310))
    c.drive(ms+3000,f); return k,q,[round(c.f(a),2) for a in(0x7E90,0x5CA4,0x5C98,0x8CE0,0x8558)]
def job(j): return j[0](j[1])
RPM=(2000.,2500.,3000.,3500.)
if __name__=='__main__':
    P=pieces()
    with Pool(8) as p: Z=p.map(job,[(drive,(e,f,i)) for _,f,i in P for e in(0,1)]+[(edge,(e,r)) for e in(0,1) for r in RPM]+[(roll,(e,ms)) for e in(0,1) for ms in(300,1500)],1)
    D={z[0]:z[1] for z in Z[:6]}; E={z[0]:z[1] for z in Z[6:14]}; R={z[0]:z[1:] for z in Z[14:]}
    X,Y,G=grid(); print('the open loop map in use, 20.19e, as AFR: load',[round(x,2) for x in X[2:7]])
    for y,g in zip(Y,G):
        if 1500<y<4001: print('  ',round(y),*['%.2f'%(14.7/(1+v)) for v in g[2:7]])
    print('edge of open loop (load) at',*RPM,'rpm: as is',*[E[0,r] for r in RPM],'| copy',*[E[1,r] for r in RPM])
    print('100 s of highway from the log: as is, copy | % open loop (log column), hops, fuel, largest difference of timing, duty, torque request')
    F=[]
    for _,f,i in P:
        a,b=D[0,f,i],D[1,f,i]; dif=[max(abs(x-y) for x,y in zip(a[q],b[q])) for q in('tim','duty','trq')]; F.append((a,b,dif))
        print('  ',f[len(L):],i,'|','%.0f %.0f (%.0f)'%(100*a['open']/a['n'],100*b['open']/b['n'],100*a['logopen']/a['n']),'| %d %d'%(a['hops'],b['hops']),'| %.1f %% less'%(100-100*b['fuel']/a['fuel']),'|',*[round(x,2) for x in dif])
    lean={ms:round(max(b-a for a,b in zip(R[0,ms][0],R[1,ms][0])),2) for ms in(300,1500)}; print('rolling into load 2.6 in 0.3 s and 1.5 s: the copy asks for at most',lean,'AFR leaner on the way; ends as is',R[0,300][1],'copy',R[1,300][1])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('M1',all(E[1,r]>=1.05 for r in RPM),'in the copy closed loop goes on to load 1.05 or more at 2000 to 3500 rpm')
    say('M2',all(abs(a['open']-a['logopen'])/a['n']<.12 for a,_,_ in F),'the replay as is has the same share of open loop as the log, within 12 %')
    say('M3',all(b['open']<a['open']*.6 and b['hops']<a['hops'] for a,b,_ in F),'copy: less open loop and fewer hops in every piece')
    say('M4',all(d[0]<.05 and d[1]<.5 and d[2]<.5 for _,_,d in F),'timing, duty and torque request do not change')
    say('M5',R[0,300][1]==R[1,300][1] and abs(R[0,300][0][-1]-R[1,300][0][-1])<.01,'at full pedal nothing changes at the end')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
