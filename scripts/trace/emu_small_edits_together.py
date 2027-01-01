#!/usr/bin/env python3
"""Row 353: the small edits of items 509/510, 517, 525, 494, 527 and 537 each alone and all in one copy of 20.19e in memory.  Does each still do its job when the others are there, and is anything new?
  stutter = stock tip-in start and amount + straight pedal line | cut = boost cut 21 psi, wait 5 | target = Target Boost 17 / 14 / 13.5 psi at 5600 / 6000 / 6400 | edge = open loop from load 1.06 | airflow = smoother MAF curve | timing = 2 degrees less at load 2.13 and more, 2600 to 4400 rpm
Pull in 3rd with the turbo model (wastegate well, and stuck shut), pedal swings, 100 s of logged highway, steady points.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_both_stutter_edits as S,emu_boost_cut_that_works as C,emu_boost_target_for_injectors as B,emu_open_loop_edge_moved as O,emu_airflow_curve as A,emu_less_timing_in_boost as T,emu_knock_whole_program as K
import rom_checksum,log_replay as LR
M=K.M; BASE=M.ROMS['20.19e']
ONE={'stutter':S.both(),'cut':C.make(21,5),'target':B.capped('20.19e',B.CAP),'edge':O.rom(1),'airflow':A.copy(),'timing':T.edit(['Base Timing Primary Non-Cruise'])[0]}
def diff(r): return {i for i in range(len(BASE)) if r[i]!=BASE[i] and not rom_sum(i)}
def rom_sum(i): return i in SUM
SUM=set.intersection(*[{i for i in range(0xFFB00,len(BASE)) if r[i]!=BASE[i]} for r in ONE.values()])|{i for i in range(0xFFB00,0xFFC00)}
DIFF={n:diff(r) for n,r in ONE.items()}
def together():
    r=bytearray(BASE)
    for n,x in ONE.items():
        for i in DIFF[n]: r[i]=x[i]
    return bytes(rom_checksum.fix(r))
V=('as is',)+tuple(ONE)+('all',)
M.ROMS.update(ONE); M.ROMS['as is']=BASE; M.ROMS['all']=together()
for m in(S.M,C.M,C.W.M,O.M,A.M,B.M,LR.M if hasattr(LR,'M') else M): m.ROMS.update({n:M.ROMS[n] for n in V})
def pull(k):
    n,fault=k; W=C.W; PSI,ATM,at=C.PSI,C.ATM,C.at; hold,slope,tau=C.TURBOS[0]
    c=W.Car('20.19e',dict(rpm=3000.,pedal=1.15,map=500.,maf=1.75,speed=60.),gear=3,rom=M.ROMS[n],force={**C.HEALTHY_NET,0x6354:90.,0x6898:ATM*PSI,0x689C:ATM*PSI}); [c.e.put(x,1,0) for x in C.HEALTHY_NET]; c.drive(40000)
    s=dict(p=0.,rpm=3000.); d=[75.]; L=[]; t0=c.t; cut=[0,0]
    def f(_,t):
        if t%4: return
        if not t%12: d.append(c.f(0x5C98)); d[:]=d[-7:]; s['rpm']=min(6400.,s['rpm']+6.6)
        off=c.u16(0x7D80)==0xFFFF; cut[1]+=off and not cut[0]; cut[0]=off; goal=at(C.HOLD,s['rpm'])+hold+slope*(d[0]-60)+(99 if fault else 0)
        s['p']+=(-30 if off else max(-30.,min(at(C.RISE,s['rpm']),(goal-s['p'])/tau)))*.004; p=s['p']=max(0.,min(45.,s['p']))
        c.state(dict(rpm=s['rpm'],pedal=4.4,map=(p+ATM)*PSI,maf=C.volts('20.19e',min(430.,.095*(p+ATM)*s['rpm']/60)),speed=20*s['rpm']/1000)); L.append((s['rpm'],p,c.f(0x5CA4)/PSI,c.f(0x5C98),c.f(0x7E90),c.f(0x7D94)/1000,c.f(0x63F8)))
    c.drive(7000,f); return k,L,cut[1],sorted({q for t,q in c.said(t0)}),dict(c.e.bad)
def swing(k): return k,S.swing((k[0],k[1]))
def road(k):
    n,f,i=k; rows=O.LR.load(f,i,2500); o=[0,0,0.,0,0.,0]; was=0
    for r in rows: r.setdefault('load',60*r['MAF']/max(1,r['RPM'])); r.setdefault('mrp',r['MAP']-r['ATM(psi)'])
    for r,x,R in LR.replay('20.19e',rows,trims=True,rom=M.ROMS[n]):
        op=R.e.f(0x798C)>0; o[0]+=1; o[1]+=op; o[3]+=op and not was; was=op; o[2]+=max(0,x['IPW']-.8)*r['RPM']; o[4]+=x['Timing']
    return k,o
PT=((2000,.4),(2400,.8),(3000,.95),(3200,1.3),(2800,2.0),(3400,2.4),(4400,2.6),(5200,2.4))
def still(k):
    n,r,l=k; c=K.Knock(n,r,l); c.drive(4500); return k,c.f(0x7E90),c.f(0x7D94)/1000,c.f(0x7310),c.f(0x9244),c.f(0x5C98),c.f(0x8558),dict(c.e.bad)
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    both=[(a,b,len(DIFF[a]&DIFF[b])) for a in ONE for b in ONE if a<b and DIFF[a]&DIFF[b]]; print('bytes changed:',{n:len(v) for n,v in DIFF.items()},'| bytes two edits both change:',both or 'none'); P=O.pieces()[:1]; SW=((1.3,5.),(3.,5.))
    with Pool(10) as p: Z=p.map(job,[(pull,(n,x)) for n in V for x in((0,1) if n in('as is','cut','all') else (0,))]+[(road,(n,f,i)) for n in V for _,f,i in P]+[(swing,(n,s)) for n in('as is','stutter','all') for s in SW]+[(still,(n,*q)) for n in V for q in PT],1)
    U={k[0]:k for _,k in Z if _=='still'}; G=lambda f:[z[1] for z in Z if z[0]==f]; PU={z[0]:z[1:] for z in G('pull')}; RO={z[0][0]:z[1] for z in G('road')}; SWI={z[0]:z[1][2] for z in G('swing')}; at=lambda L,r:next(x for x in L if x[0]>=r)
    print('pull in 3rd, 3000 to 6400 rpm | boost/target psi, timing, pulse ms at 3600, 4800, 5600, 6000, 6400 | highest boost, cuts, codes | wastegate stuck shut: highest boost, cuts, codes')
    for n in V: a,b=PU[n,0],PU.get((n,1)); print('  %-8s|'%n,' '.join('%.1f/%.1f %.1f %.1f;'%tuple(at(a[0],r)[i] for i in(1,2,4,5)) for r in(3600,4800,5600,6000,6399)),'| %.1f %d %s |'%(max(x[1] for x in a[0]),a[1],a[2]),'%.1f %d %s'%(max(x[1] for x in b[0]),b[1],b[2]) if b else '-')
    print('the same pull, timing and ECU load, from 3200 rpm: as is, airflow, timing, all | all against the sum of the two alone'); Q=[]
    for r in range(3200,4700,200):
        t,l=({n:at(PU[n,0][0],r)[i] for n in V} for i in(4,6)); x=t['all']-(t['airflow']+t['timing']-t['as is']); Q.append((r,x,t,l)); print('   %d | timing %.1f %.1f %.1f %.1f | load %.2f %.2f %.2f %.2f | %+.1f'%(r,*[t[n] for n in('as is','airflow','timing','all')],*[l[n] for n in('as is','airflow','timing','all')],x))
    print('100 s of highway: % open loop, hops, fuel against as is %, timing in the middle |',*['%s %.0f %d %+.1f %.1f;'%(n,100*o[1]/o[0],o[3],100*o[2]/RO['as is'][2]-100,o[4]/o[0]) for n,o in RO.items()])
    print('tip-in pulses in 6 s of pedal swing +-1.3, 3.0 % at 5 Hz |',*['%s %d %d;'%(n,SWI[n,SW[0]],SWI[n,SW[1]]) for n in('as is','stutter','all')])
    print('steady: rpm, load | as is: timing, pulse ms, mixture command, cam, duty, torque request | all: the same | timing and pulse the single edits add up to')
    off=[]
    for q in PT:
        a=U['as is',*q][1:7]; b=U['all',*q][1:7]; t=a[0]+sum(U[n,*q][1]-a[0] for n in ONE); w=a[1]
        for n in ONE: w*=U[n,*q][2]/a[1]
        off.append((abs(b[0]-t),abs(b[1]/w-1)*100)); print('  ',*q,'|',*['%.3g'%x for x in a],'|',*['%.3g'%x for x in b],'| %.1f %.2f'%(t,w))
    print('most the sum is off: timing %.2f degrees, pulse %.1f %%'%(max(x[0] for x in off),max(x[1] for x in off)),'| bad',[z[-1] for z in G('still')+G('pull') if z[-1]])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    a,z,base=PU['all',0],PU['all',1],PU['as is',0]; top=lambda x:max(q[1] for q in x[0])
    say('Y0',not any(x[-1] for x in G('still')+G('pull')) and not both,'every function ran; no byte is changed by two edits')
    say('Y1',not a[1] and not a[2] and abs(top(a)-top(base))<.5,'all together, normal pull: no cut, no code, highest boost %.1f psi as before (%.1f)'%(top(a),top(base)))
    say('Y2',z[1] and 'P0108' not in z[3-1] and top(z)<27,'all together, wastegate stuck shut: cut %d times, highest boost %.1f psi, no P0108'%(z[1],top(z)))
    say('Y3',all(abs(at(a[0],r)[2]-at(PU['target',0][0],r)[2])<.1 for r in(5600,6000,6399)) and RO['all'][3]==RO['edge'][3] and SWI['all',SW[1]]==SWI['stutter',SW[1]],'boost target, highway open loop and tip-in pulses are the same as with that edit alone')
    say('Y4',max(x[0] for x in off)<.15,'steady points at a given airflow: timing is the sum of the single edits')
    w=max(Q,key=lambda x:abs(x[1])); say('Y5',w[1]>.3,'in a pull it is not: at %d rpm the airflow edit takes the ECU load from %.2f to %.2f, and timing is %.1f more than the two alone add up to'%(w[0],w[3]['as is'],w[3]['all'],w[1]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
