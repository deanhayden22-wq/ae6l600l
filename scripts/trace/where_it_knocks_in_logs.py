#!/usr/bin/env python3
"""Row 339: where the 20.19c / 20.19e raw logs (not in the repo) knock: every FBKC step of -1.4 or FLKC step of -1.0 in one row, by rpm and load, against the time spent there; and base timing + knock advance at those spots, tune and stock."""
import csv,glob,os,statistics as st,sys
from bisect import bisect_right
from collections import Counter,defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
RB=(1000,1600,2200,2600,3000,3400,3800,4400,5200,7000); LB=(.3,.7,.9,1.05,1.2,1.5,2.,2.5,4.5); K=('time','RPM','FBKC','FLKC','MAF','IAT','IPW','Throttle','Timing','avcs')
def read(f):
    E=[]; T=defaultdict(float); R=[]; cut=-99; last=-9
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=dict(zip(K,[float(r[k]) for k in K]))
        except Exception: continue
        if R and x['time']<=R[-1]['time']: continue
        x['load']=60*x['MAF']/max(300,x['RPM'])
        if R and x['time']-R[-1]['time']<.3:
            a=R[-1]; dt=x['time']-a['time']; c=(bisect_right(RB,x['RPM'])-1,bisect_right(LB,x['load'])-1)
            if x['IPW']<.9: cut=x['time']
            elif 0<=c[0]<len(RB)-1 and 0<=c[1]<len(LB)-1: T[c]+=dt
            n=max(0,round((a['FBKC']-x['FBKC'])/1.4)) if a['FBKC']-x['FBKC']>1 else 0
            if a['FLKC']>-.01 and abs(x['FLKC']+1)<.02 and x['load']>1.2: n=1
            if n and x['time']-last>.6:
                old=next((y for y in reversed(R) if x['time']-y['time']>.5),a); E.append((c,x['RPM'],x['load'],x['IAT'],'after a fuel cut' if x['time']-cut<2.5 else 'plate opening' if a['Throttle']-old['Throttle']>3 else 'steady or slow',a['Timing'],a['avcs'],'19e' if '20.19e' in f else '19c',os.path.basename(os.path.dirname(f))[:10]))
            if n: last=x['time']
        else: cut=-99
        R.append(x); R[:]=R[-40:]
    return E,dict(T)
if __name__=='__main__':
    import defs,emu_editor_limits as M
    D=defs.load()
    def tab(n,rom,load,rpm):
        t=D.get(n); v=t.read(M.ROMS[rom]); X,Y=[list(a.read(M.ROMS[rom])) for a in t.axes]
        def pos(A,x): x=min(max(x,A[0]),A[-1]); i=min(len(A)-2,max(0,bisect_right(A,x)-1)); return i,(x-A[i])/(A[i+1]-A[i])
        i,p=pos(X,load); j,q=pos(Y,rpm); return (v[j][i]*(1-p)+v[j][i+1]*p)*(1-q)+(v[j+1][i]*(1-p)+v[j+1][i+1]*p)*q
    full=lambda rom,l,r,k='Non-Cruise': tab('Base Timing Primary '+k,rom,l,r)+tab('Knock Correction Advance Max '+k,rom,l,r)
    with Pool(8) as p: Z=p.map(read,sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)),1)
    A=[e for z in Z for e in z[0]]; T=Counter(); [T.update(z[1]) for z in Z]; N=Counter(e[0] for e in A)
    print(len(A),'knock events in %.1f h;'%(sum(T.values())/3600),dict(Counter(e[4] for e in A)),dict(Counter(e[7] for e in A)))
    print('events / minutes there (per minute), rpm down, load across: '+' '.join('%.2f-%.2f'%x for x in zip(LB,LB[1:])))
    for i in range(len(RB)-1): print('   %d-%d'%(RB[i],RB[i+1]),' '.join('%14s'%('%d/%.1f%s'%(N[i,j],T[i,j]/60,' (%.2f)'%(60*N[i,j]/T[i,j]) if N[i,j] and T[i,j] else '') if T[i,j]>3 or N[i,j] else '-') for j in range(len(LB)-1)))
    print('the cells with two or more: rpm, load | events | map timing at the event (base + knock advance): tune, stock Non-Cruise, stock Cruise, tune minus stock Non-Cruise (middle) | logged timing before it | intake air F')
    for c,n in sorted(N.items()):
        if n>1:
            v=[e for e in A if e[0]==c]; m=lambda f: st.median(f(e) for e in v); print('   %d-%d %.2f-%.2f | %d | %.1f %.1f %.1f %+.1f | %.1f | %.0f to %.0f'%(RB[c[0]],RB[c[0]+1],LB[c[1]],LB[c[1]+1],n,m(lambda e:full('20.19e',e[2],e[1])),m(lambda e:full('stock',e[2],e[1])),m(lambda e:full('stock',e[2],e[1],'Cruise')),m(lambda e:full('20.19e',e[2],e[1])-full('stock',e[2],e[1])),m(lambda e:e[5]),min(e[3] for e in v),max(e[3] for e in v)))
    print('by load band, all speeds from 1600 rpm: '+', '.join('%.2f-%.2f: %d in %.1f min (%.2f per min)'%(LB[j],LB[j+1],sum(N[i,j] for i in range(1,9)),sum(T[i,j] for i in range(1,9))/60,60*sum(N[i,j] for i in range(1,9))/max(1,sum(T[i,j] for i in range(1,9)))) for j in range(2,8)))
    print('by intake air: '+', '.join('%d-%d F: %d'%(a,b,sum(a<=e[3]<b for e in A)) for a,b in((30,50),(50,70),(70,90),(90,110),(110,140))))
