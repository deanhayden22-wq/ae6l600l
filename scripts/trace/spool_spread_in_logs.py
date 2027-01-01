#!/usr/bin/env python3
"""Row 329: how much the spool differs from pull to pull in the 20.19c / 20.19e raw logs at the same duty: boost gained per second while more than 4 psi short of the target, torque request over 300, 2400 to 4000 rpm (logs not in the repo)."""
import os,statistics as st,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from full_pedal_by_gear_in_logs import rows,gear
def pulls():
    P=[]; cur=[]
    for n,x in rows():
        x['n']=n; x['b']=x['map']-x['atm']; go=x['tq']>300 and x['tgt']-x['b']>4 and x['tgt']>12 and 2400<x['rpm']<4000
        if go and cur and (x['f']!=cur[-1]['f'] or not 0<x['t']-cur[-1]['t']<.5): P.append(cur); cur=[]
        if go: cur.append(x)
        elif cur: P.append(cur); cur=[]
    return [p for p in P if len(p)>3]
if __name__=='__main__':
    O=[]; print('rom, folder, time | gear, rpm from, to | s | boost from, to | psi per s | duty middle')
    for p in pulls():
        a,b=p[1],p[-1]; dt=b['t']-a['t']
        if dt<.2: continue
        q=(b['b']-a['b'])/dt; O.append((gear(b),st.mean(x['rpm'] for x in p),q)); print('  ',a['n'],a['f'].split('/')[-2],a['t'],'|',gear(b),'%.0f %.0f'%(a['rpm'],b['rpm']),'| %.2f | %.1f %.1f | %.1f | %.0f'%(dt,a['b'],b['b'],q,st.median(x['duty'] for x in p)))
    for lo,hi in((2600,3000),(3000,3300),(3300,3700)):
        v=[q for h,r,q in O if h==2 and lo<=r<hi]
        if len(v)>3: print('2nd gear, middle of the pull at %d to %d rpm: %d pulls, middle %.1f, spread (standard deviation) %.1f psi per s'%(lo,hi,len(v),st.median(v),st.stdev(v)),'; pulls needed at EACH setting to see 15 %% more: %.0f, 30 %% more: %.0f'%tuple(2*(2.8*st.stdev(v)/(d*st.median(v)))**2 for d in(.15,.3)))
