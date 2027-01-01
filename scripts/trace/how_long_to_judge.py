#!/usr/bin/env python3
"""Row 396: how often does the staged score rule of 20.19f (steps of FBKC a minute in the 5th gear zone: 0.2 or less = worked, 0.4 or more = not) give the wrong answer, and how long must the drive be?
Incidents come by chance (Poisson); each has 1, 2 or 3 steps as often as in the logs (9 incidents, 12 steps in the 20.19e logs, item 581).  Then a better rule.  No logs needed."""
import math,random,sys
SIZE=(1,1,1,1,1,1,2,2,2); MEAN=sum(SIZE)/len(SIZE)                                        # 9 incidents, 12 steps
NOW,PAST=.33,.20                                                                          # incidents a minute: 20.19 to 20.19e, 20.12 to 20.18a
def po(k,l): return math.exp(-l+k*math.log(l)-math.lgamma(k+1)) if l>0 else float(k==0)
def cdf(k,l): return sum(po(i,l) for i in range(int(k)+1)) if k>=0 else 0.
def steps(lam,T,lo,hi):
    """chance that steps/T <= lo, and >= hi"""
    L=lam*T; n=int(L+8*math.sqrt(L)+12); D={0:1.}; a=b=0.
    for k in range(n+1):
        w=po(k,L)
        for s,p in D.items(): a+=w*p*(s<=lo*T+1e-9); b+=w*p*(s>=hi*T-1e-9)
        q={}
        for s,p in D.items():
            for z in SIZE: q[s+z]=q.get(s+z,0)+p/len(SIZE)
        D=q
    return a,b
def need(a,b,alpha=.1,power=.8):
    """minutes in the zone until: counting c or fewer incidents happens in under alpha of the cases at rate a and in over power of the cases at rate b"""
    T=1.
    while T<3000:
        c=-1
        while cdf(c+1,a*T)<=alpha: c+=1
        if c>=0 and cdf(c,b*T)>=power: return T,c
        T+=1
    return None
if __name__=='__main__':
    print('staged rule: minutes in the zone | nothing changed (%.2f incidents, %.2f steps a minute): says worked, says not worked | timing helps as in the past (%.2f): worked, not | knock gone to a quarter: worked, not'%(NOW,NOW*MEAN,PAST))
    Z={}
    for T in(15,30,45,60,90,120): Z[T]=[steps(x,T,.2,.4) for x in(NOW,PAST,NOW/4)]; print('  %3d |'%T,' | '.join('%2.0f %% %2.0f %%'%(100*a,100*b) for a,b in Z[T]))
    print('minutes needed (wrong "worked" under 10 %, right "worked" over 80 %), and the most incidents that still count as worked:'); N={}
    for n,b in(('to 0.20, as in the past',PAST),('to half',NOW/2),('to a quarter',NOW/4),('to a tenth',NOW/10)): N[n]=need(NOW,b); print('  %-26s %4d min in the zone, at most %d incidents | about %.0f h of highway'%(n,*N[n],N[n][0]/27*143/60))
    random.seed(1); w=0                                                                    # the table again by throwing dice, 20000 drives of 15 minutes
    for _ in range(20000):
        t=s=0.
        while 1:
            t+=random.expovariate(NOW)
            if t>15: break
            s+=random.choice(SIZE)
        w+=s<=3
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('J0',abs(w/20000-Z[15][0][0])<.012,'the same by throwing dice: %.0f %%'%(w/200)); say('J1',.1<Z[15][0][0]<.2 and Z[30][0][0]<.08,'nothing changed: the rule says "worked" in %.0f %% of the 15 minute drives, %.0f %% at 30'%(100*Z[15][0][0],100*Z[30][0][0]))
    say('J2',Z[15][1][0]<.5 and Z[60][1][0]<.3,'timing helps as much as in the past: the rule says "worked" in only %.0f %% at 15 minutes, and less with more driving'%(100*Z[15][1][0]))
    say('J3',N['to a quarter'][0]<20 and N['to 0.20, as in the past'][0]>60,'a drop to a quarter shows in %d minutes, one as in the past in %d'%(N['to a quarter'][0],N['to 0.20, as in the past'][0])); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
