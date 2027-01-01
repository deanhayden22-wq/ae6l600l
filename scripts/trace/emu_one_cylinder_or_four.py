#!/usr/bin/env python3
"""Row 412: how many knocks must the counters 0xFFFF81AD..B0 show before "one cylinder" can be told from "all four alike", and how long is that drive?  Chances only.
The counters also count flags at light load (item 533), so a drive gives more than the FBKC steps alone: rates per 1000 firings from item 596.  Then the same for "a flag comes right after a gain step"."""
import math,sys
from functools import lru_cache
def comp(n):
    for a in range(n+1):
        for b in range(n+1-a):
            for c in range(n+1-a-b): yield a,b,c,n-a-b-c
def P(c,q):
    n=sum(c); l=math.lgamma(n+1)
    for k,p in zip(c,q):
        if k and p<=0: return 0.
        l+=k*math.log(p)-math.lgamma(k+1) if k else 0.
    return math.exp(l)
@lru_cache(None)
def limit(n,alpha=.05):
    """smallest count of the leading cylinder that four equal ones reach in under alpha of the cases"""
    t={}
    for c in comp(n): m=max(c); t[m]=t.get(m,0.)+P(c,(.25,)*4)
    s=0.
    for m in range(n,0,-1):
        s+=t.get(m,0.)
        if s>alpha: return m+1
    return n+1
def power(n,q): k=limit(n); return sum(P(c,q) for c in comp(n) if c[0]>=k)
def need(q,w=.8):
    n=2
    while n<61:
        if power(n,q)>=w and power(n+1,q)>=w: return n
        n+=1
    return None
if __name__=='__main__':
    print('knocks seen | the leading cylinder must have at least, to say "not all alike" (5 % error)'); print('  ',', '.join('%d: %s'%(n,limit(n) if limit(n)<=n else 'never') for n in(3,4,5,6,8,10,12,15,20,30)))
    Q={'all from one cylinder':(1.,0,0,0),'80 % from one':(.8,.0667,.0667,.0666),'60 % from one':(.6,.1333,.1333,.1334),'40 % from one':(.4,.2,.2,.2)}; N={k:need(q) for k,q in Q.items()}
    RATE={'steps of FBKC on the highway (0.33 a minute)':.33,'every flag in 5th gear, 2400 to 3100 rpm, light load (0.25 per 1000 firings)':.25*2*2750/1000,'every flag at 2000 to 2400 rpm, light load (0.45)':.45*2*2200/1000}
    print('knocks needed to see it in 4 of 5 drives:',N); print('minutes for that:')
    for k,r in RATE.items(): print('   %-80s'%k,', '.join('%s %s'%(q,'%.0f'%(n/r) if n else 'over %.0f'%(60/r)) for q,n in N.items()))
    # gain steps: a slot changes its gain in a share s of the firings; if a flag has nothing to do with that, it follows within 1 firing with chance s
    print('flags that come on the first firing after a gain step, of n: needed for 5 % error, by how often the gain steps anyway'); G={}
    for s in(.01,.05,.2):
        for n in(3,5,10): G[s,n]=next((k for k in range(n+1) if sum(math.comb(n,i)*s**i*(1-s)**(n-i) for i in range(k,n+1))<=.05),None); 
        print('   gain steps in %2.0f %% of firings:'%(100*s),', '.join('%d of %d'%(G[s,n],n) if G[s,n] is not None else 'never of %d'%n for n in(3,5,10)))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('O1',abs(sum(P(c,(.25,)*4) for c in comp(12))-1)<1e-9 and abs(power(4,(1.,0,0,0))-(limit(4)<=4))<1e-12,'the chances add up'); say('O2',N['all from one cylinder']<=5,'five knocks are enough if all come from one cylinder'); say('O3',N['60 % from one']>N['80 % from one']>N['all from one cylinder'],'a weaker lean needs more')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
