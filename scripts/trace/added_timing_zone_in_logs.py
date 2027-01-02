#!/usr/bin/env python3
"""Row 428: the cells 20.19g gives more timing, in the raw logs of 20.18a to 20.19f.  Seconds spent where the edit acts, by pedal, gear and length of stay, and knock steps there.
The edit's size at each row comes from the two files' base timing maps at the logged rpm and load."""
import csv,glob,os,re,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,files_19g; files_19g.put(M.ROMS)
LOGS='/home/dean/personal/ae6l600l/logs/'; T={t.address:t for t in defs.load().tables}[0xD4714]; X=T.x_axis.read(M.ROMS['20.19g']); Y=T.y_axis.read(M.ROMS['20.19g'])
def tab(n): v=T.read(M.ROMS[n]); return v
DZ=[[b-a for a,b in zip(p,q)] for p,q in zip(tab('20.19f'),tab('20.19g'))]
def at(r,l):
    def s(A,x):
        x=min(max(x,A[0]),A[-1]); i=next(k for k in range(len(A)-1) if A[k+1]>=x); return i,(x-A[i])/(A[i+1]-A[i])
    j,u=s(Y,r); i,w=s(X,l); return (DZ[j][i]*(1-w)+DZ[j][i+1]*w)*(1-u)+(DZ[j+1][i]*(1-w)+DZ[j+1][i+1]*w)*u
K=('time','RPM','load','MPH','Accelerator','FBKC','FLKC','ECT')
def one(f):
    Z=defaultdict(float); stay=[]; st=None; kn=[]; p=None; last=-9; tot=0.
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd)
        try: ix=[hd.index(k) for k in K]
        except ValueError: return f,None
        for r in rd:
            try: x=[float(r[i]) for i in ix]
            except (ValueError,IndexError): continue
            dt=x[0]-p[0] if p else 9
            if not 0<dt<.5: p=x; st=None; continue
            e=at(x[1],x[2]) if x[1]>3600 and 1.1<x[2]<2.6 and x[7]>160 else 0.; tot+=dt*(x[4]>3)
            if e>.3 and x[4]>3:
                g=x[1]*.621/max(x[3],1); gear=min((3,4,5,2,1),key=lambda q:abs(g-{1:115,2:70,3:50,4:37,5:25}[q])); Z['s']+=dt; Z['pedal %d'%(int(x[4]//20)*20)]+=dt; Z['gear %d'%gear]+=dt; st=x[0] if st is None else st
                if (x[5]<p[5]-.3 or x[6]<p[6]-.3) and x[0]-last>3: kn.append((os.path.basename(os.path.dirname(f)),round(x[0],1),round(x[1]),round(x[2],2),x[5],x[6])); last=x[0]
            elif st is not None: stay.append(round(p[0]-st,2)); st=None
            p=x
    return f,(dict(Z),stay,kn,tot)
def files():
    o=[]
    for d in sorted(glob.glob(LOGS+'*20.1[89]*')):
        if '20.18' in d and '20.18a' not in d: continue
        c=[f for f in glob.glob(d+'/*.csv') if not re.match(r'log\d',os.path.basename(f)) and not re.search(r'day\d',os.path.basename(f))]; o+=c or glob.glob(d+'/*day*.csv') or glob.glob(d+'/log*.csv')
    return o
if __name__=='__main__':
    print('added timing, 20.19g less 20.19f, cells changed: '+', '.join('%d/%.2f %+.2f'%(Y[j],X[i],DZ[j][i]) for j in range(len(Y)) for i in range(len(X)) if abs(DZ[j][i])>.01)); F=files(); rev=lambda f:re.search(r'20\.1\d[a-g]?',os.path.dirname(f)).group()
    with Pool(8) as p: R=[z for z in p.map(one,F,1) if z[1]]
    G=defaultdict(lambda:[defaultdict(float),[],[],0.])
    for f,(Z,s,k,t) in R:
        g=G[rev(f)]; g[1]+=s; g[2]+=k; g[3]+=t
        for a,b in Z.items(): g[0][a]+=b
    for r,g in sorted(G.items()): print(r,'pedal down %.0f min | where the edit is over 0.3 deg: %.1f s in %d stays, longest %.1f s, median %.2f |'%(g[3]/60,g[0]['s'],len(g[1]),max(g[1] or [0]),sorted(g[1] or [0])[len(g[1])//2]),{a:round(b,1) for a,b in sorted(g[0].items()) if a!='s'},'| knock steps',g[2])
