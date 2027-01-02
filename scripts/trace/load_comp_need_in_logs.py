#!/usr/bin/env python3
"""Row 433: 20.19f's "Engine Load Compensation": are both maps alike, how steep is it between neighbouring cells, and does the 12-31 log ask for it?
Need = what the map holds now + the fuel error left over with the trims taken out (wideband / command x (1 + AFC + AFL) - 1, steady rows), by rpm and manifold gauge pressure.  Needs the raw log."""
import csv,glob,os,sys
from collections import defaultdict
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,mixture_before_19g_in_logs as C
D={t.address:t for t in defs.load().tables}; A,B=0xC3C3C,0xC3D3C
def grid(n,a): t=D[a]; r=M.ROMS[n]; return [float(x) for x in t.x_axis.read(r)],[float(x) for x in t.y_axis.read(r)],t.read(r)
def at(g,y,x):
    X,Y,V=g
    def s(Q,q): q=min(max(q,Q[0]),Q[-1]); i=next(k for k in range(len(Q)-1) if Q[k+1]>=q); return i,(q-Q[i])/(Q[i+1]-Q[i])
    i,w=s(X,x); j,u=s(Y,y); return (V[j][i]*(1-w)+V[j][i+1]*w)*(1-u)+(V[j+1][i]*(1-w)+V[j+1][i+1]*w)*u
K=('time','RPM','mrp','Accelerator','ECT','wbo2','FFB','AFC','AFL','MAF(V)')
def log():
    o=defaultdict(list); h=[]
    f=[x for x in glob.glob('/home/dean/personal/ae6l600l/logs/12-31 20.19f/*.csv') if not os.path.basename(x).startswith('log')][0]
    with open(f,errors='replace') as q:
        rd=csv.reader(q); hd=next(rd); ix=[hd.index(k) for k in K]
        for r in rd:
            try: x=[float(r[i]) for i in ix]
            except (ValueError,IndexError): h=[]; continue
            if h and not 0<x[0]-h[-1][0]<.2: h=[]
            h=(h+[x])[-14:]
            if len(h)<14 or x[4]<160 or x[3]<3 or not 1800<x[1]<4300: continue
            if max(y[6] for y in h)-min(y[6] for y in h)>.4 or max(y[9] for y in h)-min(y[9] for y in h)>.08 or max(y[2] for y in h)-min(y[2] for y in h)>.8: continue
            q0=x[5]/x[6]*(1+(x[7]+x[8])/100); o[round(x[1]/150)*150,round(x[2]/1.5)*1.5].append((100*(q0-1),100*(q0*C.air('20.19f',x[9])/C.air('20.19g',x[9])-1)))
    return f,o
if __name__=='__main__':
    for n in('20.19e','20.19f','20.19g'): print(n,'Cruise and Non-Cruise alike:',grid(n,A)==grid(n,B))
    print('20.19g holds the map of 20.19f:',grid('20.19g',A)==grid('20.19f',A))
    for n in('20.19e','20.19f'):
        X,Y,V=grid(n,A); s=sorted(((V[j+1][i]-V[j][i])/(Y[j+1]-Y[j])*100,Y[j],Y[j+1],X[i]) for j in range(len(Y)-1) for i in range(len(X))); print(n,'steepest with rpm, % per 100 rpm: up',['%.1f at %d-%d, %.1f psi'%q for q in s[::-1][:3]],'down',['%.1f at %d-%d, %.1f psi'%q for q in s[:3]])
    f,o=log(); G=grid('20.19f',A); P=(-7.5,-6.,-4.5,-3.,-1.5,0.,1.5); print(os.path.basename(f),'| map now > what the log asks for with the airflow curve of 20.19f, of 20.19g, % (rows); - = under 100 rows'); print('   rpm |',*['%+20.1f psi'%p for p in P])
    w=g=n=0
    for r in range(1950,4201,150):
        c=[]
        for p in P:
            L=o.get((r,p),[])
            if len(L)<100: c.append('%25s'%'-'); continue
            e,h=(sum(v[k] for v in L)/len(L) for k in(0,1)); m=at(G,r,p); c.append('%+5.1f >%+5.1f,%+5.1f (%4d)'%(m,m+e,m+h,len(L))); w+=abs(e)*len(L); g+=abs(h)*len(L); n+=len(L)
        print('  %4d |'%r,' '.join(c))
    print('mean size of the error left over: %.1f %% over %d rows'%(w/n,n)+'; with the airflow curve of 20.19g: %.1f %%'%(g/n))
