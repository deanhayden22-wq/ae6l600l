#!/usr/bin/env python3
"""Row 403: knock in the pull-away zone (1600 to 2400 rpm, log load 1.0 to 1.3, warm) by tune rev, out of all raw logs, each file once; split 1st to 3rd gear / 4th and 5th.
Beside it the cam map (0xDAC34) and base timing plus knock advance of each rev at 2000 rpm, load 1.15.  Incidents as in highway_knock_by_rev.py, but the closed pedal rule is 0.5 s."""
import csv,glob,hashlib,math,os,re
from multiprocessing import Pool
import highway_knock_by_rev as H
LOGS=[x for p in('*/log0*.csv','April/*/log0*.csv') for x in glob.glob('/home/dean/personal/ae6l600l/logs/'+p)]
def one(f):
    o={}; ev=[]; last=close=-99.; p=None; h=hashlib.md5(open(f,'rb').read()).hexdigest()
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mph,maf,fb,fl,acc,iat,ect,tim,cam=[float(r[k]) for k in('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator','IAT','ECT','Timing','avcs')]
        except Exception: continue
        if acc<1.: close=t
        L=60*maf/max(rpm,1)
        if p and 0<t-p[0]<.5 and 1600<=rpm<=2400 and 1.<=L<=1.3 and ect>160 and mph>3:
            k='low' if 1000*mph/rpm<14 else 'high'; q=o.setdefault(k,[0.,0,0.,0.]); dt=t-p[0]; q[0]+=dt; q[2]+=iat*dt; q[3]+=cam*dt
            if (p[1]-fb>.2 or .95<p[2]-fl<1.05) and t-close>=.5:
                if t-last>3: q[1]+=1; ev.append((round(t,1),round(rpm),round(L,2),cam,round(tim-fb-fl,1),round(iat),round(mph)))
                last=t
        p=(t,fb,fl)
    return f,h,o,ev
def rom(rev):
    g=[x for x in glob.glob(os.path.join(H.R,'rom','*rev %s*.bin'%rev)) if re.search(r'rev %s( |\.bin)'%re.escape(rev),x)]
    if not g: return None
    r=open(g[0],'rb').read()
    def at(a,x,y):
        t=H.BY[a]; T=t.read(r); X=t.x_axis.read(r); Y=t.y_axis.read(r); i=max(0,min(len(X)-2,H.bisect.bisect_right(X,x)-1)); j=max(0,min(len(Y)-2,H.bisect.bisect_right(Y,y)-1)); u=(x-X[i])/(X[i+1]-X[i]); v=(y-Y[j])/(Y[j+1]-Y[j])
        return (T[j][i]*(1-u)+T[j][i+1]*u)*(1-v)+(T[j+1][i]*(1-u)+T[j+1][i+1]*u)*v
    return at(0xDAC34,1.15,2000),at(0xD48D4,1.15,2000)+at(0xD5AC4,1.15,2000)
if __name__=='__main__':
    with Pool(11) as p: Z=p.map(one,sorted(LOGS),1)
    seen=set(); Q={}; E=[]
    for f,h,o,ev in Z:
        d=f.split('/')[-2]; par=f.split('/')[-3]; m=re.search(r'(20\.\d+[a-e]?)',d); rev=m.group(1) if m else('20.17a' if '17a' in d or d=='6-15' else '20.8' if d=='4-23' else 'April' if par=='April' else '?')
        if h in seen or d.startswith(('_','Older')) or d=='wot_pulls': continue
        seen.add(h); E+=[(rev,d,*x) for x in ev]
        for k,v in o.items(): q=Q.setdefault((rev,k),[0.,0,0.,0.]); q[:]=[a+b for a,b in zip(q,v)]
    key=lambda v:(float(re.match(r'20\.(\d+)',v).group(1)) if v[0]=='2' else 0,v)
    for k,n in(('low','1st to 3rd gear'),('high','4th and 5th gear')):
        print(n+': rev | minutes, incidents, a minute, 95 % range | intake F, logged cam | cam map, base + knock advance at 2000 rpm, load 1.15'); G={}
        for v in sorted({x[0] for x in Q if x[1]==k},key=key):
            s,c,i,a=Q[v,k]; M=s/60
            if M<.5: continue
            t=rom(v); print('   %-7s| %5.1f %3d  %.2f  %.2f to %.2f | %3.0f %4.1f | %s'%(v,M,c,c/M,*H.rng(c,M),i/s,a/s,'%.1f  %.1f'%t if t else '-'))
            if t: g=G.setdefault(round(t[0]),[0.,0,[]]); g[0]+=M; g[1]+=c; g[2].append(v)
        for c,g in sorted(G.items()): print('      cam map about %d | %.1f min, %d, %.2f a minute, %.2f to %.2f | %s'%(c,g[0],g[1],g[1]/g[0],*H.rng(g[1],g[0]),' '.join(g[2])))
        e=Q.get(('20.19e',k)); o=[sum(v[i] for (r,kk),v in Q.items() if kk==k and r in('20.18a','20.19','20.19b','20.19c')) for i in(0,1)]
        if e and o[0]:
            n_=e[1]+o[1]; s=e[0]/(e[0]+o[0]); print('   20.19e: %d in %.1f min; 20.18a to 20.19c: %d in %.1f min; chance of so many or more in 20.19e if nothing had changed: %.1f %%'%(e[1],e[0]/60,o[1],o[0]/60,100*sum(math.comb(n_,i)*s**i*(1-s)**(n_-i) for i in range(e[1],n_+1))))
    print('events of 20.19e: folder, time, rpm, load, cam, timing without knock feedback, intake F, mph'); [print('  ',*x[1:]) for x in E if x[0]=='20.19e']
