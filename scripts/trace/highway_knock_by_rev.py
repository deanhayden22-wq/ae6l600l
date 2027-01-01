#!/usr/bin/env python3
"""Row 395, second part: knock in the 5th gear cruise zone (3100 to 3600 rpm, log load 0.90 to 1.15, 23 to 27 mph per 1000 rpm) by tune rev, out of all raw logs, each file once.
An incident is one or more falls of FBKC, or of FLKC by a full 1.0, no more than 3 s apart; not counted within 1.5 s of a closed pedal.  Base timing plus knock advance at 3350 rpm from the rev's own file."""
import bisect,csv,glob,hashlib,math,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); R=os.path.join(H,'..','..'); sys.path[:0]=[H,os.path.join(H,'..')]
import defs
LOGS='/home/dean/personal/ae6l600l/logs/*/log0*.csv'; BY={t.address:t for t in defs.load().tables}
def one(f):
    o=[0.,0,0,0.]; last=close=-99.; p=None; h=hashlib.md5(open(f,'rb').read()).hexdigest()
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mph,maf,fb,fl,acc,iat=[float(r[k]) for k in('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator','IAT')]
        except Exception: continue
        if acc<1.: close=t
        if p and 0<t-p[0]<.5 and 3100<=rpm<=3600 and .9<=60*maf/rpm<=1.15 and 23.<=1000*mph/rpm<=27.:
            o[0]+=t-p[0]; o[3]+=iat*(t-p[0])
            if (p[1]-fb>.2 or .95<p[2]-fl<1.05) and t-close>=1.5: o[2]+=1; o[1]+=t-last>3; last=t
        p=(t,fb,fl)
    return f,h,o
def timing(rev):
    g=glob.glob(os.path.join(R,'rom','*rev %s*.bin'%rev)); g=[x for x in g if re.search(r'rev %s( |\.bin)'%re.escape(rev),x)]
    if not g: return None
    r=open(g[0],'rb').read()
    def at(a,x,y):
        t=BY[a]; T=t.read(r); X=t.x_axis.read(r); Y=t.y_axis.read(r); i=max(0,min(len(X)-2,bisect.bisect_right(X,x)-1)); j=max(0,min(len(Y)-2,bisect.bisect_right(Y,y)-1)); u=(x-X[i])/(X[i+1]-X[i]); v=(y-Y[j])/(Y[j+1]-Y[j])
        return (T[j][i]*(1-u)+T[j][i+1]*u)*(1-v)+(T[j+1][i]*(1-u)+T[j+1][i+1]*u)*v
    return at(0xD48D4,1.,3350)+at(0xD5AC4,1.,3350),at(0xDAC34,1.,3350)*1.
def rng(n,m):
    """95 % range of a rate, exact for small counts (bisection on the Poisson sum)"""
    def cum(k,l): return sum(math.exp(-l+i*math.log(l)-math.lgamma(i+1)) for i in range(k+1)) if l>0 else 1.
    def root(g):
        a,b=1e-9,n*3+20.
        for _ in range(80): c=(a+b)/2; a,b=(c,b) if g(c) else (a,c)
        return a
    return (0. if not n else root(lambda l:1-cum(n-1,l)<.025))/m,root(lambda l:cum(n,l)>.025)/m
if __name__=='__main__':
    seen=set(); Q={}
    with Pool(11) as p: Z=p.map(one,sorted(glob.glob(LOGS)),1)
    for f,h,o in Z:
        d=f.split('/')[-2]; m=re.search(r'(20\.\d+[a-e]?)',d); rev=m.group(1) if m else('20.17a' if '17a' in d or d=='6-15' else '?')
        if h in seen or d.startswith(('_','Older')): continue
        seen.add(h); q=Q.setdefault(rev,[0.,0,0,0.]); q[:]=[a+b for a,b in zip(q,o)]
    print('rev | minutes in the zone, incidents, steps | incidents a minute, 95 % range | intake F | base + knock advance at 3350 rpm, load 1.0, cam map'); G={}
    for v in sorted(Q,key=lambda v:(float(re.match(r'20\.(\d+)',v).group(1)) if v[0]=='2' else 0,v)):
        m,n,s,i=Q[v]; m/=60
        if m<1: continue
        t=timing(v); print('  %-7s| %5.1f %3d %3d | %.2f  %.2f to %.2f | %3.0f | %s'%(v,m,n,s,n/m,*rng(n,m),i/m/60,'%.1f  %.1f'%t if t else '-'))
        if t: g=G.setdefault(round(t[0],1),[0.,0,[]]); g[0]+=m; g[1]+=n; g[2].append(v)
    print('by timing: degrees | minutes, incidents, a minute, 95 % range'); [print('  %.1f | %5.1f %3d  %.2f  %.2f to %.2f | %s'%(k,g[0],g[1],g[1]/g[0],*rng(g[1],g[0]),' '.join(g[2]))) for k,g in sorted(G.items())]
    a,b=G[min(G)],G[max(G)]; n=a[1]+b[1]; s=a[0]/(a[0]+b[0]); P=sum(math.comb(n,k)*s**k*(1-s)**(n-k) for k in range(a[1]+1)); print('chance of so few or fewer at the lower timing if timing did not matter: %.0f %%'%(100*P))
    c=[Q[v] for v in('20.19','20.19c') if v in Q]; d=Q['20.18a']; print('same cam (12.4): 20.18a at %.1f degrees %.2f a minute, 20.19 and 20.19c at %.1f %.2f a minute'%(timing('20.18a')[0],d[1]/d[0]*60,timing('20.19c')[0],sum(x[1] for x in c)/sum(x[0] for x in c)*60))
