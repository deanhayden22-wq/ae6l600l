#!/usr/bin/env python3
"""Row 365: timing at the two spots of open-issues item 3 (1779 rpm, load 1.00, 127 F; 2735 rpm, load 1.01, 106 F) by intake air temperature, in stock, 20.18a (before the 1.41 degree change), 20.19c and 20.19e; and knock steps in all 20.1x raw logs at load 0.8 to 1.2 by air temperature and engine speed.  Needs the raw logs."""
import csv,glob,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
from emu_knock_whole_program import volts
AIR=(40,60,80,95,110,127,150); SPOT=((1779.,1.0),(2735.,1.01)); ROM=('stock','20.18a','20.19c','20.19e'); BAND=((0,60),(60,80),(80,95),(95,110),(110,200)); RB=((1500,2200),(2200,3000),(3000,4000))
def hold(k):
    n,rpm,load,a=k; c=W.Car(n,dict(rpm=rpm,speed=rpm/35.,pedal=2.2,map=650.,maf=volts(n,load*rpm/60)),force={0x6354:90.,0x6364:(a-32)/1.8}); c.drive(6000); return k,c.f(0x7E90),c.f(0x63F8),c.f(0x7F48),dict(c.e.bad)
def log(f):
    o={}; p=None; ev=[]; rev='20.19' if '20.19' in f else 'older'
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,maf,fb,fl,iat=[float(r[k]) for k in('time','RPM','MAF','FBKC','FLKC','IAT')]
        except Exception: continue
        if p and 0<t-p[0]<.5 and .8<=60*maf/rpm<1.2:
            q=next((q for q in RB if q[0]<=rpm<q[1]),None); b=next((b for b in BAND if b[0]<=iat<b[1]),None)
            if q and b:
                z=o.setdefault((rev,q,b),[0.,0]); z[0]+=t-p[0]
                if (fb<p[1]-.1 or fl<p[2]-.1) and (not ev or t-ev[-1]>1): z[1]+=1; ev.append(t)
        p=(t,fb,fl)
    return o,re.search(r'20\.1\d+[a-e]?',f).group()
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    L=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.1*/**/log0*.csv',recursive=True))
    with Pool(11) as p: Z=p.map(job,[(hold,(n,*s,a)) for n in ROM for s in SPOT for a in AIR]+[(log,f) for f in L],1)
    R={z[0]:z[1:] for n,z in Z if n=='hold'}; O={}; V={}
    for n,z in Z:
        if n=='log':
            for k,v in z[0].items():
                q=O.setdefault(k,[0.,0]); q[0]+=v[0]; q[1]+=v[1]
                if k[1]!=RB[2] and k[2][0]>=95: q=V.setdefault(z[1],[0.,0,0]); q[0]+=v[0]/60; q[1]+=v[1]; q[2]+=1
    print('timing by intake air F',*AIR)
    for s in SPOT:
        for n in ROM: print('   %d rpm load %.2f %-7s'%(*s,n),' '.join('%5.1f'%R[n,*s,a][0] for a in AIR),'| base map %.1f'%R[n,*s,80][2])
    print(len(L),'logs, load 0.8 to 1.2: revs, rpm | intake air: minutes, knock events (1 s apart), per minute'); tot={}
    for v in('older','20.19'):
        for q in RB: print('   %-6s %d-%d |'%(v,*q),' | '.join('%d-%d: %.0f, %d, %.2f'%(*b,O[v,q,b][0]/60,O[v,q,b][1],O[v,q,b][1]/O[v,q,b][0]*60) for b in BAND if (v,q,b) in O and O[v,q,b][0]>60))
    print('   1500 to 3000 rpm over 95 F, by rev: minutes, knock events:',', '.join('%s %.1f, %d'%(k,*V[k][:2]) for k in sorted(V)))
    for b in BAND:
        z=[O[k] for k in O if k[2]==b and k[0]=='20.19']; tot[b]=(sum(x[0] for x in z)/60,sum(x[1] for x in z))
    print('   20.19 all rpm |',' | '.join('%d-%d: %.0f, %d, %.2f'%(*b,*tot[b],tot[b][1]/max(.1,tot[b][0])) for b in BAND)); ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('L0',not any(r[3] for r in R.values()),'every function ran'); a=SPOT[0]; T=lambda n,s,x:R[n,*s,x][0]
    say('L1',T('20.19e',a,80)-T('20.19e',a,127)>1,'at 1779 rpm the tune takes %.1f degrees off between 80 and 127 F, stock %.1f'%(T('20.19e',a,80)-T('20.19e',a,127),T('stock',a,80)-T('stock',a,127)))
    say('L2',T('stock',a,127)-T('20.19e',a,127)>5 and T('stock',SPOT[1],110)-T('20.19e',SPOT[1],110)>5,'20.19e against stock at the spots: %+.1f at 127 F, %+.1f at 106 to 110 F'%(T('20.19e',a,127)-T('stock',a,127),T('20.19e',SPOT[1],110)-T('stock',SPOT[1],110)))
    rt=lambda *k:(sum(V[x][1] for x in k),sum(V[x][0] for x in k)); a,b,c=rt('20.18'),rt('20.18a'),rt(*[k for k in V if k.startswith('20.19')]); d=rt(*[k for k in V if k<'20.18'])
    say('L3',a[0]/a[1]>4*max(b[0]/b[1],c[0]/c[1]),'1500 to 3000 rpm over 95 F, events a minute: before 20.18 %.1f, 20.18 %.1f, 20.18a %.1f, 20.19 and later %.1f'%tuple(x[0]/x[1] for x in(d,a,b,c)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
