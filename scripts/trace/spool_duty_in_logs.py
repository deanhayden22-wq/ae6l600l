#!/usr/bin/env python3
"""Row 320: wastegate duty while the turbo spools at full pedal, 2300 to 3700 rpm, 20.19c / 20.19e raw logs, against "Max Wastegate Duty_" and the cap of 80 (logs not in the repo; path in L)."""
import os,statistics as st,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M
from full_pedal_by_gear_in_logs import rows,gear
D=defs.load()
def table(n):
    t=D.get('Max Wastegate Duty_'); i=D.get('Initial Wastegate Duty_'); r=M.ROMS[n]; f=lambda v:[float(x) for x in v]
    return f(t.x_axis.read(r)),f(t.y_axis.read(r)),t.read(r),f(i.x_axis.read(r)),f(i.y_axis.read(r)),i.read(r),t.x_axis.name,t.y_axis.name
def at(X,Y,V,x,y):
    def p(A,v):
        v=min(max(v,A[0]),A[-1]); i=max(k for k in range(len(A)-1) if A[k]<=v) if v>A[0] else 0; return i,(v-A[i])/(A[i+1]-A[i])
    i,a=p(X,x); j,b=p(Y,y); return (1-b)*((1-a)*V[j][i]+a*V[j][i+1])+b*((1-a)*V[j+1][i]+a*V[j+1][i+1])
if __name__=='__main__':
    T={n:table(n) for n in('20.19c','20.19e')}; print('axes',T['20.19c'][6:]); B={}; P=[]
    was=None
    for n,x in rows():
        if x['tq']>335 and 2300<x['rpm']<3700 and x['tgt']-(x['map']-x['atm'])>3:
            X,Y,V,X2,Y2,V2,*_=T[n]; xx=(x['tq'],x['rpm']) if 'orque' in T[n][6] else (x['ped'],x['rpm']); mx=min(80,at(X,Y,V,*xx)); ini=at(X2,Y2,V2,*xx)
            B.setdefault((n,int(x['rpm']//200*200)),[]).append((x['duty'],mx,ini,x['tgt'],x['map']-x['atm'],x['thr']))
    print('rom, rpm from | rows | logged duty quarters | table max (80 at most), initial | target, boost | throttle')
    for k,v in sorted(B.items()):
        if len(v)>7: m=lambda i:st.median(q[i] for q in v); print('  ',*k,'|',len(v),'|',*['%.0f'%q for q in st.quantiles([q[0] for q in v],n=4)],'| %.0f %.0f | %.1f %.1f | %.0f'%(m(1),m(2),m(3),m(4),m(5)))
