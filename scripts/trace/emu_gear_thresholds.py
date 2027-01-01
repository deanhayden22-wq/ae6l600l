#!/usr/bin/env python3
"""Row 399: "Gear Determination Thresholds" of the tune (7197 / 5350 / 4101 / 2967 rpm per mile) against the proposed 7700 / 5480 / 4250 / 2967, on this gearbox.
Borders, how much clutch slip or tyre difference each gear stands, in the whole program; what a misread gear changes at full pedal; and, with the raw logs there, how many logged rows would change and whether the tyres did."""
import csv,glob,os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import rom_checksum,emu_gear_believed as G
M=G.W.M; E=M.ROMS['20.19e']; NEW=(7700,5480,4250,2967,482.8); OLD=(7197.47,5350.11,4101.15,2967.13,482.8); KM=96560.6/60                           # rpm per mile -> rpm per km/h: / 1.609344
def make():
    r=bytearray(E)
    for a in(0xC3474,0xC3488,0xC349C):
        for i,v in enumerate(NEW): struct.pack_into('>f',r,a+4*i,96560.6/v if i!=3 else struct.unpack_from('>f',E,a+12)[0])
    return bytes(rom_checksum.fix(r))
M.ROMS['proposed']=make(); N=('20.19e','proposed'); RM={g:x*1.609344*60 for g,x in G.REAL.items()}
def slip(k):
    n,g=k; c=G.car(n,g); c.drive(3000); o={}
    for i in range(0,31): G.go(c,n,g,times=1-i/100); c.drive(120); o[-i]=c.b(0x6810)
    G.go(c,n,g); c.drive(200)
    for i in range(0,31): G.go(c,n,g,times=1+i/100); c.drive(120); o[i]=c.b(0x6810)
    lo=next((i for i in range(0,31) if o[-i]!=g),99); hi=next((i for i in range(0,31) if o[i]!=g),99); return k,lo,o.get(-lo),hi,o.get(hi),dict(c.e.bad)
def wrong(k):
    """full pedal in gear g at the real speed of that gear, with the gear bytes held at b"""
    g,b,rpm=k; c=G.car('20.19e',g,float(rpm),4.4,2.2); c.drive(1000); c.e.set({0x6810:b}) if b!=g else None; c.drive(5000); return k,c.b(0x6810),c.f(0x8558),c.f(0x5CA4)/51.71493,c.f(0x5C98),c.f(0x7E90),c.f(0x8CE0),dict(c.e.bad)
def log(f):
    o={}; r5=[]; d=os.path.basename(os.path.dirname(f))
    for r in csv.DictReader(open(f,errors='replace')):
        try: rpm,mph,acc=float(r['RPM']),float(r['MPH']),float(r['Accelerator'])
        except Exception: continue
        if rpm<1000 or mph<5: continue
        q=60*rpm/mph; b=lambda T:next((i+1 for i in range(5) if q>=T[i]),6); x,y=b(OLD),b(NEW); o['n']=o.get('n',0)+1
        if x!=y: o[x,y]=o.get((x,y),0)+1; near=min(RM,key=lambda g:abs(q/RM[g]-1)); k=('within 4 %% of gear',near) if abs(q/RM[near]-1)<.04 else 'between gears'; o[k]=o.get(k,0)+1
        if mph>60 and 2250<q<2500: r5.append(q)
    return d,o,r5
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    LG=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19*/log0*.csv'))
    with Pool(11) as p: Z=p.map(job,[(slip,(n,g)) for n in N for g in G.REAL]+[(wrong,(g,b,r)) for g,b in((3,3),(3,2),(4,4),(4,3),(2,2),(2,3),(2,1)) for r in(3600,4800,6200)]+[(log,f) for f in LG],1)
    S={z[0]:z[1:] for f,z in Z if f=='slip'}; X={z[0]:z[1:] for f,z in Z if f=='wrong'}
    print('rpm per mile of each gear:',' '.join('%d: %.0f'%x for x in RM.items())); print('gear | slower wheels by % until misread (as), faster by % | 20.19e | proposed (99 = not within 30 %)')
    for g in RM: print('   %d |'%g,' | '.join('%2d (%s)  %2d (%s)'%S[n,g][:4] for n in N))
    print('full pedal, real gear, gear byte held at, rpm | torque request, boost target psi, duty, timing, plate'); [print('   %d %d %d |'%k,'%.0f %.1f %.1f %.1f %.0f'%v[1:6]) for k,v in X.items()]
    T={}; five={}
    for f,z in Z:
        if f!='log': continue
        for k,v in z[1].items(): T[k]=T.get(k,0)+v
        five.setdefault(z[0],[]).extend(z[2])
    if T: print('logged rows whose gear would change:',{str(k):v for k,v in T.items()}); print('5th gear, rpm per mile (middle value) by log folder:',', '.join('%s %.0f'%(d,sorted(v)[len(v)//2]) for d,v in five.items() if len(v)>500))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('T0',not any(v[-1] for v in list(S.values())+list(X.values())),'every function ran'); a,b=S['20.19e',3],S['proposed',3]; say('T1',b[0]>a[0],'3rd stands %d %% slip before it reads as 2nd, now %d'%(b[0],a[0]))
    m={n:min(min(S[n,g][0],S[n,g][2]) for g in RM) for n in N}; say('T2',m['proposed']>m['20.19e'],'narrowest gap of any gear: %d %% against %d'%(m['proposed'],m['20.19e']))
    say('T3',all(abs(X[3,2,r][i]-X[3,3,r][i])<(.5 if i==1 else .1) for r in(3600,4800,6200) for i in range(1,6)),'3rd read as 2nd changes nothing at full pedal'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
