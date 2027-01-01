#!/usr/bin/env python3
"""Row 314: swings of engine speed at a steady pedal, in gear, warm, 1200 to 3000 rpm, in the 20.19c / 20.19e raw logs: which logged number swings with rpm and which comes first (logs not in the repo; path in L).
Windows of 4 s: pedal within 8 % (or within 1.2 % with the word still behind the script name), 2 to 35 %, rpm / speed constant within 6 % (clutch up), trend over 1 s taken out.  Lag > 0: the number moves AFTER rpm, < 0: before."""
import csv,glob,statistics as st,sys
L='/home/dean/personal/ae6l600l/logs/'; COL=dict(pedal='Accelerator',plate='Throttle',timing='Timing',cmd='FFB',afc='AFC',wide='wbo2',maf='MAF',cam='avcs',pulse='IPW',tq='RQTQ')
PMAX=1.2 if 'still' in sys.argv else 8.
def series():
    seen=set()
    for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
        R=[]
        for r in csv.DictReader(open(f,errors='replace')):
            try: x=dict(t=float(r['time']),rpm=float(r['RPM']),mph=float(r['MPH']),ped=float(r['Accelerator']),ect=float(r['ECT']),**{k:float(r[c]) for k,c in COL.items()})
            except Exception: continue
            k=(x['t'],x['rpm'],x['maf'])
            if k in seen: continue
            seen.add(k); R.append(x)
        yield f,R
def flat(v,n=12):
    s=[0.]
    for a in v: s.append(s[-1]+a)
    return [v[i]-(s[i+n+1]-s[i-n])/(2*n+1) for i in range(n,len(v)-n)]
def corr(a,b):
    ma,mb=st.mean(a),st.mean(b); sa=sum((x-ma)**2 for x in a)**.5; sb=sum((x-mb)**2 for x in b)**.5
    return sum((x-ma)*(y-mb) for x,y in zip(a,b))/(sa*sb) if sa>1e-9 and sb>1e-9 else 0.
def windows():
    for f,R in series():
        i=0
        while i+124<=len(R):
            w=R[i:i+124]; p=[x['ped'] for x in w]
            if 2<min(p) and max(p)-min(p)<=PMAX and max(p)<35 and w[-1]['t']-w[0]['t']<5.3 and min(x['ect'] for x in w)>170 and min(x['mph'] for x in w)>6 and 1200<min(x['rpm'] for x in w) and max(x['rpm'] for x in w)<3000 and min(x['pulse'] for x in w)>1:
                g=[x['rpm']/x['mph'] for x in w[::25]]
                if max(g)<1.06*min(g): yield f,w; i+=100; continue
            i+=12
if __name__=='__main__':
    W=[]
    for f,w in windows(): d=flat([x['rpm'] for x in w]); W.append((st.pstdev(d),f,w,d))
    W.sort(key=lambda x:-x[0]); n=len(W); print(n,'windows; rpm swing (standard deviation) quarters',[round(x,1) for x in st.quantiles([x[0] for x in W],n=4)],'top 5 %% over %.1f'%W[n//20][0])
    top=W[:max(20,n//50)]; low=W[n//2:n//2+len(top)]
    print('the',len(top),'strongest:'); [print('   %.1f rpm'%s,f[len(L):],'%.1f s'%w[0]['t'],'rpm %.0f mph %.0f pedal %.0f plate %.0f'%tuple(st.mean(x[k] for x in w) for k in('rpm','mph','ped','plate'))) for s,f,w,_ in top[:12]]
    print('number | its own swing: strongest, middle windows | best correlation with rpm (middle of the windows), at lag ms')
    for k in COL:
        o=[]
        for s,f,w,d in top:
            q=flat([x[k] for x in w]); c={j:corr(d[8:-8],q[8+j:len(q)-8+j]) for j in range(-8,9)}; o.append(c)
        m={j:st.median(c[j] for c in o) for j in o[0]}; b=max(m,key=lambda j:abs(m[j])); sw=lambda S_:st.median(st.pstdev(flat([x[k] for x in w])) for _,_,w,_ in S_)
        print('   %-7s'%k,'%.2f %.2f'%(sw(top),sw(low)),'| %.2f at %d ms'%(m[b],b*40),'| by lag -240,-120,0,120,240:',*['%.2f'%m[j] for j in(-6,-3,0,3,6)])
    H={}
    for s,_,w,_ in top: h=(int(st.mean(x['rpm'] for x in w)//400*400),); H[h]=H.get(h,0)+1
    A={}
    for s,_,w,_ in W: h=(int(st.mean(x['rpm'] for x in w)//400*400),); A[h]=A.get(h,0)+1
    print('share of windows that are among the strongest, by rpm:',{h[0]:'%.1f %%'%(100*H.get(h,0)/A[h]) for h in sorted(A)})
    print('period'); 
    for s,f,w,d in top[:14]:
        a=[corr(d[:-j],d[j:]) for j in range(1,40)]; k=next((j for j in range(2,38) if a[j]>a[j-1] and a[j]>=a[j+1] and a[j]>.2),None)
        print('  ',round(s,1),f[len(L):],round(w[0]['t'],1),'gear ratio %.1f'%(w[0]['mph']*1609/w[0]['rpm']),'period ms',k and (k+1)*40,'autocorr',k and round(a[k],2),'pedal swing',round(st.pstdev(flat([x['pedal'] for x in w])),2),'timing swing',round(st.pstdev(flat([x['timing'] for x in w])),2))
