#!/usr/bin/env python3
"""Score the knock of new logs against what the car did before: minutes, incidents and a verdict for each zone.

    python scripts/score_log.py "logs/<day>"  ["logs/<another day>" ...]        folders or csv files, all of ONE tune rev

Reads only.  A step is a fall of FBKC by more than 0.2 or of FLKC by one full 1.0; steps within 3 s are one incident.  The verdict compares with the
count before, chance included both ways (one in ten): "not enough yet" is the normal answer for the first hours.  Zones and numbers: items 581, 582,
588, 589, 592, 606, 622, 643 and 1219 in docs/corrections.md; page docs/staged-20.19f.md (the December plan, item 607).  Test: scripts/trace/emu_score_log.py."""
import csv,glob,math,os,sys
NEED=('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator','ECT','IAT','Trgt_Boost')
# name, rpm, log load, mph per 1000 rpm, seconds after a closed pedal that do not count, least intake air F, minutes and incidents before, from where
ZONES=(('highway, 5th gear, 3100 to 3600 rpm, load 0.90 to 1.15',3100,3600,.90,1.15,23.,27.,1.5,-99,52.,17,'20.19 to 20.19e'),
       ('pull-away, 1st to 3rd gear, 1600 to 2400 rpm, load 1.0 to 1.3',1600,2400,1.,1.3,0.,14.,.5,-99,1.24,6,'20.19e'),
       ('rolling on, 4th and 5th gear, 1600 to 2400 rpm, load 1.0 to 1.3',1600,2400,1.,1.3,14.,27.,.5,-99,3.3,0,'20.19e'),
       ('warm days, all gears, 2400 to 3000 rpm, load 1.0 to 1.2, intake air over 95 F',2400,3000,1.,1.2,0.,99.,.5,95,3.94,1,'20.18a to 20.19c'),
       ('part pedal, all gears, 4000 to 5200 rpm, load 1.45 to 1.95: the added timing of 20.19g',4000,5200,1.45,1.95,0.,99.,0.,-99,1.3,0,'20.18a to 20.19f'))
ADDED=4; ENOUGH=2.3        # the zone of item 622; minutes without an incident that rule out one a minute (item 643)
def files(a):
    o=[]
    for x in a: o+=sorted(glob.glob(os.path.join(x,'**','*.csv'),recursive=True)) if os.path.isdir(x) else [x]
    return o
def read(f,seen):
    """seen: rows of earlier files (a day file made of log0001, log0002 ... holds the same rows); per zone [seconds, steps, incidents, list of incidents]; seconds of full pedal with boost; rows that could not be read; rows seen before"""
    o=[[0.,0,0,[]] for _ in ZONES]; last=[-99.]*len(ZONES); close=-99.; p=None; full=best=run=0.; bad=old=0
    with open(f,errors='replace',newline='') as h:
        R=csv.DictReader(h)
        if any(k not in (R.fieldnames or ()) for k in NEED): return None
        for r in R:
            try: t,rpm,mph,maf,fb,fl,acc,ect,iat,tb=[float(r[k]) for k in NEED]
            except (TypeError,ValueError): bad+=1; continue
            key=hash((t,rpm,mph,maf,acc,iat,ect))
            if key in seen: old+=1; p=None; run=0.; continue
            seen.add(key)
            if acc<1.: close=t
            dt=t-p[0] if p else 0.
            if 0<dt<.5 and rpm>500:
                L=60*maf/rpm; q=1000*mph/rpm; run=run+dt if tb>14 and acc>60 and rpm>2500 else 0.; best=max(best,run); full+=dt if run else 0.; st=p[1]-fb>.2 or .95<p[2]-fl<1.05
                for i,(_,r0,r1,l0,l1,g0,g1,w,hot,*_) in enumerate(ZONES):
                    if r0<=rpm<=r1 and l0<=L<=l1 and g0<=q<=g1 and ect>160 and mph>3 and iat>=hot:
                        z=o[i]; z[0]+=dt
                        if st and t-close>=w:
                            z[1]+=1
                            if t-last[i]>3: z[2]+=1; z[3].append((os.path.basename(f),round(t,1),round(rpm),round(L,2),round(iat),t-close))
                            last[i]=t
            else: run=0.
            p=(t,fb,fl)
    return o,full,best,bad,old
def few(n,m,N,M):
    """chance of n or fewer of the n+N incidents falling in these m minutes if the rate had not changed, and of n or more"""
    k=n+N; s=m/(m+M); q=[math.comb(k,i)*s**i*(1-s)**(k-i) for i in range(k+1)]; return sum(q[:n+1]),sum(q[n:])
def verdict(n,m,N,M):
    if m<=0: return 'not driven'
    a,b=few(n,m,N,M)
    if a<=.1: return 'FEWER than before'
    if b<=.1: return 'MORE than before'
    return 'not enough yet'
def still(n,m,N,M):
    """minutes more, without one further incident and at the pace of half the old rate, until the verdict could be FEWER"""
    o=[]
    for rate in(0.,N/M/2):
        x=m
        while x<m+600 and few(n+math.floor(rate*(x-m)),x,N,M)[0]>.1: x+=max(.05,M/200)
        o.append(x-m if x<m+600 else None)
    return o
def main(a):
    if not a or a[0] in('-h','--help'): print(__doc__); return 2
    T=[[0.,0,0,[]] for _ in ZONES]; seen=set(); full=best=0.; n=0; twice=0
    for f in files(a):
        z=read(f,seen)
        if z is None: print('columns missing, left out:',f); continue
        n+=1; twice+=z[4]; full+=z[1]; best=max(best,z[2])
        if z[3]: print('%d rows unreadable in %s'%(z[3],f))
        for t,q in zip(T,z[0]):
            for i in range(4): t[i]+=q[i]
    if not n: print('no log read'); return 1
    print('%d log file(s)'%n+(', %d rows that were in an earlier file too are counted once'%twice if twice else ''))
    for (name,*_,M,N,src),(s,st,k,ev) in zip(ZONES,T):
        m=s/60; v=verdict(k,m,N,M); print('%s\n   %.1f min, %d incidents (%d steps)%s; before (%s): %.2f a minute -> %s'%(name,m,k,st,', %.2f a minute'%(k/m) if m>=.5 else '',src,N/M,v))
        if name==ZONES[ADDED][0] and m>0:
            print('   '+('two or more incidents: take the added timing out again (item 643)' if k>1 else 'one incident: a warning, drive no more of this zone before the log is read' if k else 'no knock: rules out more than %.1f a minute'%(ENOUGH/m)+('' if m>=ENOUGH else '; %.1f more minutes without an incident would rule out one a minute'%(ENOUGH-m))))
        if v=='not enough yet' and N:
            x,y=still(k,m,N,M); w=lambda q:'over 600' if q is None else '%.0f'%q if q>=10 else '%.1f'%q; print('   could say FEWER after %s more minutes in this zone without an incident, %s at half the old pace'%(w(x),w(y)))
        for e in ev: print('      %s at %.1f s: %d rpm, load %.2f, intake %d F'%e[:5]+(', %.1f s after a press'%e[5] if e[5]<1 else ''))
        j=sum(e[5]<1 for e in ev)
        if j: print('   %d of %d in the first second after a press, where every tune has steps and knock or noise is open (items 1205, 1212); the count before has such steps in it too'%(j,k))
    print('full pedal with boost: %.0f s in all, longest %.1f s%s'%(full,best,'' if best>=3 else '; the pull 2500 to 5200 rpm in 3rd gear is still to be driven (545)')); return 0
if __name__=='__main__': sys.exit(main(sys.argv[1:]))
