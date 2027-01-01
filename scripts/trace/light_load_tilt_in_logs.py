#!/usr/bin/env python3
"""Row 341: what the closed loop trims of the 20.19c / 20.19e raw logs (not in the repo) depend on at light load, 1.36 to 2.45 V.
One least-squares fit with an offset per log folder (day), an error for each airflow curve point, a share of the load compensation table and a dead time error (error % = k x 0.1 ms / pulse).
+ = too much fuel, so the trims take fuel away.  Each day is left out once to see how far the numbers move."""
import csv,glob,os,statistics as st,sys
from bisect import bisect_right
from collections import defaultdict,deque
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import airflow_curve_in_logs as A
KEY=('time','FFB','AFC','AFL','RPM','MAF(V)','IPW','ECT','MAP','ATM(psi)','IAT','MPH')
def read(f):
    o=[]; w=deque(); last=-9; d=os.path.basename(os.path.dirname(f)).split(' 20.19')[0].replace(' weekend','')
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=tuple(float(r[k]) for k in KEY)
        except Exception: continue
        if w and not 0<x[0]-w[-1][0]<.3: w.clear()
        w.append(x)
        while x[0]-w[0][0]>1.5: w.popleft()
        if x[0]-w[0][0]<1.3 or x[0]-last<.5 or x[7]<165 or min(y[6] for y in w)<1.2 or x[11]<5: continue
        V=[y[5] for y in w]; F=[y[1] for y in w]
        if max(V)-min(V)>.06 or min(F)<14.3 or abs(x[2])<.001: continue
        m=lambda i: st.mean(y[i] for y in w); last=x[0]; o.append((d,m(5),m(4),m(8)-m(9),m(6),m(10),-m(2)-m(3)))
    return o
def solve(M,n):
    for i in range(n):
        q=M[i][i]
        for j in range(n):
            if j!=i and M[j][i]: k=M[j][i]/q; M[j]=[x-k*y for x,y in zip(M[j],M[i])]
    return [M[i][n]/M[i][i] for i in range(n)]
def comp():
    import defs,emu_editor_limits as E
    R=(E.ROMS if hasattr(E,'ROMS') else E.M.ROMS)['20.19e']; t=defs.load().get('Engine Load Compensation Cruise (MP)'); X,Y=[list(a.read(R)) for a in t.axes]; v=t.read(R)
    def at(A,x): x=min(max(x,A[0]),A[-1]); i=min(len(A)-2,max(0,bisect_right(A,x)-1)); return i,(x-A[i])/(A[i+1]-A[i])
    def f(rpm,p): i,a=at(X,p); j,b=at(Y,rpm); return (v[j][i]*(1-a)+v[j][i+1]*a)*(1-b)+(v[j+1][i]*(1-a)+v[j+1][i+1]*a)*b
    return f
def fit(P,X,Y,I,use=('curve','comp','dead')):
    days=sorted({p[0] for p in P}); N=[('d',d) for d in days]+([('v',i) for i in I] if 'curve' in use else [])+[('comp',0)]*('comp' in use)+[('dead',0)]*('dead' in use); ix={k:i for i,k in enumerate(N)}; n=len(N); M=[[0.]*(n+1) for _ in range(n)]; rows=[]
    for d,v,rpm,mp,pw,iat,e,c in P:
        i=max(I[0],min(I[-2],bisect_right(X,v)-1)); q=min(1,max(0,(v-X[i])/(X[i+1]-X[i]))); g=Y[i]*(1-q)+Y[i+1]*q; t={ix['d',d]:1.}
        if 'curve' in use: t[ix['v',i]]=Y[i]*(1-q)/g; t[ix['v',i+1]]=Y[i+1]*q/g
        if 'comp' in use: t[ix['comp',0]]=c
        if 'dead' in use: t[ix['dead',0]]=10/pw
        rows.append((t,e))
        for a in t:
            M[a][n]+=t[a]*e
            for b in t: M[a][b]+=t[a]*t[b]
    for i,k in enumerate(N):
        M[i][i]+=30. if k[0]=='v' else 1e-6
    r=solve(M,n); res=[e-sum(t[a]*r[a] for a in t) for t,e in rows]
    return {k:r[i] for k,i in ix.items()},(sum(x*x for x in res)/len(res))**.5
if __name__=='__main__':
    with Pool(8) as p: Q=[x for v in p.map(read,sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)),1) for x in v]
    X,Y=A.curve(); f=comp(); P=[(*x,f(x[2],x[3])) for x in Q if 1.34<x[1]<2.47]; I=[i for i,x in enumerate(X) if 1.35<x<2.46]; days=sorted({p[0] for p in P})
    print(len(P),'calm closed loop points on',len(days),'days'); m=st.median
    print('measured, middle of the day for each band: day | air F | 1.50-1.70 V | 1.70-1.85 V | 1.90-2.12 V | 2.12-2.45 V | tilt (last two minus first)')
    for d in days:
        b=[[p[6] for p in P if p[0]==d and lo<=p[1]<hi] for lo,hi in((1.5,1.7),(1.7,1.85),(1.9,2.12),(2.12,2.45))]; s=['%+5.1f'%m(x) if len(x)>19 else '    -' for x in b]
        print('  %-6s | %3.0f |'%(d,m(p[5] for p in P if p[0]==d)),' | '.join(s),'| %s'%('%+.1f'%(m(b[2]+b[3])-m(b[0])) if len(b[0])>19 and len(b[2]+b[3])>19 else '-'))
    print('scatter left (root mean square %), day offset plus:'); base=fit(P,X,Y,I,())[1]; print('   nothing %.2f'%base)
    for u in(('curve',),('comp',),('dead',),('curve','dead'),('curve','comp'),('curve','comp','dead')): print('   %-20s %.2f'%(' + '.join(u),fit(P,X,Y,I,u)[1]))
    full,_=fit(P,X,Y,I); J=[fit([p for p in P if p[0]!=d],X,Y,I)[0] for d in days]; lo=lambda k:min(j[k] for j in J); hi=lambda k:max(j[k] for j in J)
    w=lambda r:st.mean(r['v',i] for i in I)
    print('load compensation: share of the table that shows up as too much fuel %.2f (%.2f to %.2f with a day left out)'%(full['comp',0],lo(('comp',0)),hi(('comp',0))))
    print('dead time too long by %.3f ms (%.3f to %.3f)'%(full['dead',0]/10,lo(('dead',0))/10,hi(('dead',0))/10))
    print('curve point error against the average of these points, %: volts | g/s | error | with a day left out | bump of the curve')
    for i in I: z=[j['v',i]-w(j) for j in J]; print('  %.3f | %5.1f | %+5.1f | %+5.1f to %+5.1f | %+5.1f'%(X[i],Y[i],full['v',i]-w(full),min(z),max(z),A.bump(X,Y,i)))
    print('day offsets, %:',', '.join('%s %+.1f'%(d,full['d',d]+w(full)) for d in days))
    warm=[p for p in P if p[0][0] in '78']; cold=[p for p in P if p[0][0]=='1']
    print('warm days (July, August) and cold days (November, December): volts band | g/s | warm % (n, air F) | cold % (n, air F) | change % | change as g/s of air | as ms of pulse')
    for lo,hi in((1.36,1.5),(1.5,1.6),(1.6,1.7),(1.7,1.8),(1.8,1.9),(1.9,2.0),(2.0,2.12),(2.12,2.3),(2.3,2.46)):
        a,b=[[p for p in q if lo<=p[1]<hi] for q in(warm,cold)]
        if min(len(a),len(b))<25: continue
        g=m([Y[min(range(len(X)),key=lambda i:abs(X[i]-p[1]))] for p in a+b]); x,y=m(p[6] for p in a),m(p[6] for p in b); print('  %.2f-%.2f | %4.0f | %+5.1f (%d, %.0f) | %+5.1f (%d, %.0f) | %+5.1f | %+.2f | %+.3f'%(lo,hi,g,x,len(a),m(p[5] for p in a),y,len(b),m(p[5] for p in b),y-x,g*(y-x)/100,m(p[4] for p in a+b)*(y-x)/100))
    print('1.50 to 1.75 V by pulse length: pulse ms | warm % (n) | cold % (n)')
    B=sorted(p[4] for p in P if 1.5<=p[1]<1.75); c=[0,B[len(B)//3],B[2*len(B)//3],99]
    for i in range(3): a,b=[[p[6] for p in q if 1.5<=p[1]<1.75 and c[i]<=p[4]<c[i+1]] for q in(warm,cold)]; print('  %.2f to %.2f | %s | %s'%(max(c[i],B[0]),min(c[i+1],B[-1]),*['%+.1f (%d)'%(m(v),len(v)) if len(v)>9 else '- (%d)'%len(v) for v in(a,b)]))
    print('inside one day: % per 10 F of intake air (each day about its own middle)')
    for lo,hi in((1.5,1.75),(1.9,2.45)):
        n=t=0; each=[]
        for d in days:
            q=[p for p in P if p[0]==d and lo<=p[1]<hi]
            if len(q)<40: continue
            mx,my=st.mean(p[5] for p in q),st.mean(p[6] for p in q); s1=sum((p[5]-mx)*(p[6]-my) for p in q); s2=sum((p[5]-mx)**2 for p in q); n+=s1; t+=s2; each.append('%s %+.1f'%(d,10*s1/s2))
        print('  %.2f to %.2f V: %+.2f all together; '%(lo,hi,10*n/t),', '.join(each))
