#!/usr/bin/env python3
"""Row 324: which boost numbers move with intake air temperature, stock / 20.19c / 20.19e, -20 to 90 C.  About 1 minute.
1 sweep at full pedal, boost held 6 psi short; 2 the turbo model of item 478 in cold air; 3 cold pulls of the car replayed, with the logged temperature and with 20 C."""
import csv,os,struct,sys,statistics as st
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W,defs,log_replay as P,emu_boost_loop_whole_program as B
from emu_knock_whole_program import volts
PSI=B.PSI; ATM=14.4; T=('stock','20.19c','20.19e'); AIR=(-20.,-10.,-5.,0.,5.,10.,15.,20.,30.,40.,60.,90.); RPM=(2600.,3200.,4000.,5000.,6000.)
SHORT=lambda p:p*1.8+32
D=defs.load(); NAMES={'target':'Target Boost Compensation (IAT)_','duty':'Initial/Max Wastegate Duty Compensation (IAT)','P':'TD Proportional Compensation (IAT)','I':'TD Integral Positive Compensation (IAT)'}
def table(n,q,c):
    t=D.get(NAMES[q]); x=[(float(v)-32)/1.8 for v in t.axes[0].read(W.M.ROMS[n])]; y=[1+float(v)/100 for v in t.read(W.M.ROMS[n])]
    return B.at(list(zip(x,y)),c)
def sweep(k):
    n,rpm=k; a=ATM*PSI
    s=lambda p:dict(rpm=rpm,pedal=4.4,map=(p+ATM)*PSI,maf=volts(n,min(400.,.095*(p+ATM)*rpm/60)),speed=.02*rpm)
    c=W.Car(n,s(6.),gear=3,force={**B.HEALTHY_NET,0x6354:90.,0x6364:20.,0x6898:a,0x689C:a}); [c.e.put(x,1,0) for x in B.HEALTHY_NET]; c.drive(8000); o={}
    for t in AIR:
        c.e.set({0x6364:t}); c.drive(300); g=c.f(0x5CA4)/PSI; c.state(s(max(0.,g-6))); c.drive(700)
        o[t]=dict(target=c.f(0x5CA4)/PSI,abs=c.f(0x5CA8)/PSI,duty=c.f(0x5C98),limit=c.f(0x5CC4),cell=c.f(0x5CB8),mcell=c.f(0x5CC8),atm=c.f(0x5CCC),b=c.f(0x5CD0),P=c.f(0x5CAC),I=c.f(0x5CB0),closed=c.b(0x5D19),torque=c.f(0x8558),boost=max(0.,g-6))
    return k,o,dict(c.e.bad)
def pull(k):
    n,air=k; C=W.Car
    B.W.Car=lambda *a,**q:C(*a,**{**q,'force':{**q['force'],0x6364:air}})
    try: _,r,L=B.run((n,3,3000,6000,5400,ATM,0,.55,.35,1))
    finally: B.W.Car=C
    return k,r,next(x[3] for x in L if x[1]>=4000),max(x[4] for x in L)
def rep(k):
    f,air=k; R=P.load(os.path.join(H,'log_extracts',f)); o=[]
    if air is not None: R=[{**r,'IAT':SHORT(air)} for r in R]
    for r,q,_ in P.replay('20.19e',R,trims=True): o.append((r['IAT'],r['Trgt_Boost'],q['Trgt_Boost'],r['wgdc'],q['wgdc'],r['Accelerator']))
    return k,o
def go(j): return j[0](j[1])
FILES=sorted(f for f in os.listdir(os.path.join(H,'log_extracts')) if f.startswith('cold_pull_'))
if __name__=='__main__':
    J=[(pull,(n,a)) for n in T[1:] for a in (-20.,-10.,0.,5.,20.)]+[(rep,(f,a)) for f in FILES for a in (None,20.)]+[(sweep,(n,r)) for n in T for r in RPM]
    with Pool(11) as p: Z=p.map(go,J,1)
    S={z[0]:z for z in Z if len(z)==3}; U={z[0]:z for z in Z if len(z)==4}; L={z[0]:z[1] for z in Z if len(z)==2}
    print('1  full pedal, 3rd gear, boost 6 psi short, outside 14.4 psi.  Boost target psi / duty % / + = feedback switched off (target under the gate)')
    print('   intake air C (F)     ',*[f'{a:4.0f} ({SHORT(a):3.0f}) ' for a in AIR])
    for (n,r),(_,o,_b) in S.items(): print(f'   {n:7}{r:6.0f} rpm      ',*[f"{o[a]['target']:4.1f}/{o[a]['duty']:4.1f}{'+' if o[a]['closed'] else ' '}" for a in AIR])
    print('2  3rd gear pull 3000 to 6000 rpm with the turbo model: air C | target psi at 4000 rpm | most duty | most over target | psi at the end over target | code')
    for (n,a),(_,r,m,d) in U.items(): print(f"   {n:7}{a:5.0f} | {m:5.1f} | {d:5.1f} | {r['over']:5.2f} | {r['end']:5.2f} | reached after {r['reached']} s | {r['codes'][0][1] if r['codes'] else '-'}")
    print('3  cold pulls of 20.19e replayed, rows with target over 12 psi and pedal over 20 %: middle difference program - log')
    X={}
    for (f,a),o in L.items():
        v=[x for x in o if x[1]>12 and x[5]>20 and x[3]>20]; X[f,a]=(len(v),st.median(x[2]-x[1] for x in v),st.median(x[4]-x[3] for x in v)); print(f"   {f:28} {'logged air' if a is None else '20 C      '} rows {len(v):4} | target {X[f,a][1]:+.2f} psi | duty {X[f,a][2]:+.2f} %")
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t,flush=True)
    say('C0',not any(z[2] for z in S.values()) and not any(z[1]['bad'] for z in U.values()),'every function ran')
    w=max(abs(o[a]['abs']/o[20.]['abs']-table(n,'target',a)/table(n,'target',20.)) for (n,r),(_,o,_b) in S.items() for a in AIR if abs(o[a]['torque']-o[20.]['torque'])<.01)
    say('C1',w<.002,f'target (absolute) follows its table; largest difference {w:.4f}')
    w=max(abs(o[a]['b']-table(n,'duty',a)) for (n,r),(_,o,_b) in S.items() for a in AIR); cap={'stock':90.,'20.19c':80.,'20.19e':80.}
    v=max(abs(o[a]['limit']-min(cap[n],o[a]['mcell']*o[a]['atm']*o[a]['b'])) for (n,r),(_,o,_b) in S.items() for a in AIR)
    say('C2',w<.004 and v<.01,f'the duty factor is its table ({w:.4f}) and scales start value and limit, before the cap ({v:.4f})')
    say('C3',all(abs(o[a][q]-o[20.][q])<.05 for (n,r),(_,o,_b) in S.items() if n!='stock' for a in AIR if a>=20 for q in('target','limit')),'tune: target and duty limit are the same from 20 to 90 C')
    say('C4',all(abs(o[a]['target']-o[20.]['target'])<.02 for (n,r),(_,o,_b) in S.items() if n!='stock' for a in AIR if a>=0) and all(o[-10.]['target']<o[0.]['target']-1 for (n,r),(_,o,_b) in S.items() if n!='stock'),'tune: target only falls below 0 C')
    say('C5',all(o[10.]['target']<o[20.]['target']-.5 for (n,r),(_,o,_b) in S.items() if n=='stock'),'stock: target already falls below 20 C')
    a=[x for (f,t),x in X.items() if t is None]; b=[x for (f,t),x in X.items() if t is not None]
    say('C6',all(abs(x[2])<.6 for x in a) and all(x[2]>2 for x in b),'the logs show the duty reduction: right with the logged temperature, too high with 20 C')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
