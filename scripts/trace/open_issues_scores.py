#!/usr/bin/env python3
"""Row 390: one number per open issue of docs/open-issues.md, for each revision with logs, from the raw logs (25 Hz files log0*.csv).
Knock step = FBKC falls by 0.5 or more; not within 1.5 s of pedal below 1 % counts as 'load knock'.  Load = MAF x 60 / rpm.  Injector share = IPW x rpm / 1200.
The same drive copied into two folders is counted once (same first 200 rows)."""
import csv,glob,hashlib,os,sys
from multiprocessing import Pool
L='/home/dean/personal/ae6l600l/logs'
def one(k):
    rev,p=k; h=hashlib.md5(''.join(open(p,errors='replace').readlines()[1:200]).encode()).hexdigest()
    a=dict(t=0.,load_k=0,coast_k=0,deep=0.,cr_t=0.,cr_k=0,hot_t=0.,hot_k=0,pull_t=0.,pull_k=0,b_t=0.,b_k=0,hw=0.,hw_ol=0.,inj=0.,boost=-9.,full=0.,fl=0.)
    last=None; off=-9.; run=0.
    for r in csv.DictReader(open(p,errors='replace')):
        try: t,n,m,ped,fb,fk,ip,mph,iat=(float(r[c]) for c in('time','RPM','MAF','Accelerator','FBKC','FLKC','IPW','MPH','IAT')); mp=float(r['MAP'])-float(r['ATM(psi)']) if 'MAP' in r else float(r['mrp']); ol=float(r['CL/OL'])
        except (KeyError,ValueError,TypeError): continue
        if n<500: last=None; continue
        if last is None or not 0<t-last[0]<.5: last=(t,fb); continue
        dt=t-last[0]; l=m*60/n; a['t']+=dt
        if ped<1: off=t
        st=fb-last[1]<=-.5 and fb<0; real=st and t-off>1.5; a['load_k']+=real; a['coast_k']+=st and not real; a['deep']=min(a['deep'],fb); last=(t,fb)
        for z,c in(('cr',3200<=n<=3550 and .93<=l<=1.14 and mph>70),('hot',1600<=n<=3000 and .8<=l<=1.2 and iat>95),('pull',1600<=n<=2400 and 1<=l<=1.3 and mph<50),('b',mp>8)): a[z+'_t']+=dt*c; a[z+'_k']+=real*c
        if mph>70 and ped>2: a['hw']+=dt; a['hw_ol']+=dt*(ol not in(7,8))*(1)
        a['inj']=max(a['inj'],ip*n/1200); a['boost']=max(a['boost'],mp); a['fl']+=dt*(fk<0)
        run=run+dt if ped>90 and mp>8 else 0.; a['full']=max(a['full'],run)
    return rev,h,a
if __name__=='__main__':
    F=[(rev,p) for rev in('20.18a','20.19','20.19c','20.19e') for d in glob.glob(L+'/* '+rev) for p in sorted(glob.glob(d+'/log0*.csv'))]
    with Pool(8) as p: Z=p.map(one,F,1)
    for rev in('20.18a','20.19','20.19c','20.19e'):
        seen=set(); T=None
        for r,h,a in Z:
            if r!=rev or h in seen: continue
            seen.add(h)
            if T is None: T=dict(a)
            else:
                for k in a: T[k]=min(T[k],a[k]) if k=='deep' else max(T[k],a[k]) if k in('inj','boost','full') else T[k]+a[k]
        if not T: print(rev,'no logs'); continue
        q=lambda z:'%d in %.1f min'%(T[z+'_k'],T[z+'_t']/60)
        print('%-7s %5.1f h | knock steps on the pedal %d (%.1f an hour), after a lift %d, deepest %.2f | highway cruise cell %s | 95 F and up, load 0.8-1.2 %s | pull-away cell %s | over 8 psi %s'%(rev,T['t']/3600,T['load_k'],T['load_k']/T['t']*3600,T['coast_k'],T['deep'],q('cr'),q('hot'),q('pull'),q('b')))
        print('        open loop over 70 mph %.0f %% of %.0f min | highest boost %.1f psi, injector share %.0f %%, longest full pedal in boost %.1f s | learned knock below 0 for %.1f %% of the time'%(100*T['hw_ol']/max(T['hw'],1),T['hw']/60,T['boost'],T['inj'],T['full'],100*T['fl']/T['t']))
