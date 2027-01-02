#!/usr/bin/env python3
"""Row 492: cells that stick out from their neighbours.  For every defined table with at least 9 cells in a row or 3 x 3: distance of a cell from the straight line between its two neighbours (by axis value), in both directions, against the table's usual distance.
A cell is listed when in EVERY direction it has, it is off by more than 6 times the table's middle value of that distance and by more than 3 % of the table's range, with both sides bending the same way (a spike, not a step).
Columns: 20.19g against 20.19e and stock: is the spike new in the tune?   odd_cells.py [20.19g]"""
import os,sys,statistics as st
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[os.path.join(H,'..'),H]
import defs,compare_on_engine as E
D=defs.load(); STOCK=os.path.join(H,'..','..','rom','ae5l600l.bin')
def grid(t,r):
    v=t.read(r); a=[x.read(r) for x in t.axes]
    return v if v and isinstance(v[0],list) else [v],a
def spikes(t,r):
    v,a=grid(t,r); R=len(v); N=len(v[0]); f=lambda s:all(isinstance(x,(int,float)) for x in s)
    if R*N<9: return {}
    XX=YY=None
    for q in a:
        if len(q)==N and XX is None: XX=q
        elif len(q)==R: YY=q
    up=lambda q,n:q if q and f(q) and all(b<c for b,c in zip(q,q[1:])) else range(n)
    X,Y=up(XX,N),up(YY,R)
    al=[x for w in v for x in w]
    if not f(al) or max(al)==min(al): return {}
    rng=max(al)-min(al); dx={}; dy={}
    for j in range(R):
        for i in range(1,N-1): k=(X[i]-X[i-1])/(X[i+1]-X[i-1]); dx[j,i]=v[j][i]-(v[j][i-1]+(v[j][i+1]-v[j][i-1])*k)
    for i in range(N):
        for j in range(1,R-1): k=(Y[j]-Y[j-1])/(Y[j+1]-Y[j-1]); dy[j,i]=v[j][i]-(v[j-1][i]+(v[j+1][i]-v[j-1][i])*k)
    mx=st.median(map(abs,dx.values())) if dx else 0; my=st.median(map(abs,dy.values())) if dy else 0; o={}
    for j in range(R):
        for i in range(N):
            g=[(d[j,i],m) for d,m in((dx,mx),(dy,my)) if (j,i) in d]
            if len(g)<(2 if R>2 and N>2 else 1): continue
            if all(abs(z)>6*m and abs(z)>.03*rng for z,m in g) and len({z>0 for z,_ in g})==1:
                # both neighbours on the same side: a spike
                n=[v[j][i-1],v[j][i+1]] if 0<i<N-1 else []; n+=[v[j-1][i],v[j+1][i]] if 0<j<R-1 else []
                if all(v[j][i]>q for q in n) or all(v[j][i]<q for q in n): o[j,i]=(v[j][i],n,X[i],Y[j],rng)
    return o
if __name__=='__main__':
    g=sys.argv[1] if len(sys.argv)>1 else '20.19g'; F={k:E.rom(k) for k in(g,'20.19e')}; F['stock']=E.rom(STOCK)
    n=0
    for t in D.tables:
        if not t.address or t.n_cells<9: continue
        try: s={k:spikes(t,r) for k,r in F.items()}
        except Exception as e: continue
        n+=1
        for c in s[g]:
            v,nb,x,y,rng=s[g][c]; print('%-4s %-62s x %s y %s: %.3g between %s'%('NEW' if c not in s['stock'] else 'old',t.name[:62],round(x,2),round(y,2),v,', '.join('%.3g'%q for q in nb)),'' if c in s['20.19e'] else '(not in 20.19e)')
    print(n,'tables looked at')
