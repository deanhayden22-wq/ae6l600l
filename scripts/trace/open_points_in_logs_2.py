#!/usr/bin/env python3
"""Row 425: what old logs still say about the open points of items 595 to 603.  Needs the raw logs (log_frames.py).
 1. Item 603: roll-on knock in 4th and 5th by cam group, now split by intake air, so 20.19e/f are compared with driving in the same air; cam 21 also after the June repairs only.
 2. Item 601: 2400 to 3000 rpm, load 1.0 to 1.2, 4th gear and up: incidents by intake air and cam group.
 3. Item 597: highway incidents (3100 to 3600 rpm, load 0.90 to 1.15, 5th gear) by rev, with the log of 2026-12-31.
An incident = FBKC or FLKC steps less than 3 s apart, none counted within 0.5 s of a closed pedal (rule of score_log.py)."""
import math
import numpy as np,log_frames
from pull_away_knock_by_rev import H
CAM={'20.15':'cam 21','20.16':'cam 21','20.17':'cam 21','20.17a':'cam 21','20.18':'cam 21','20.19e':'19e/f','20.19f':'19e/f','20.18a':'cam 10','20.19':'cam 10','20.19b':'cam 10','20.19c':'cam 10'}
def prep():
    import pandas as pd
    d=log_frames.load(); d=d[d['rev'].isin(list(CAM))&d['ECT'].notna()].copy(); n=d['file']!=d['file'].shift(); dt=d['time'].diff(); d['dt']=np.where(n|(dt<=0)|(dt>=.5),0,dt)
    fb,fl=-d['FBKC'].diff(),-d['FLKC'].diff(); c=d['time'].where(d['Accelerator']<1).groupby(d['file'],observed=True).ffill(); away=(d['time']-c).fillna(99)
    d['step']=(d['dt']>0)&((fb>.2)|((fl>.95)&(fl<1.05)))&(away>=.5); d['g']=d['rev'].astype(str).map(CAM); d['day']=d['file'].astype(str).str.split('/').str[-2]
    return d[(d['ECT']>160)&(d['MPH']>3)]
def count(z):
    s=z[z['step']]; n=0; last=('',-99.)
    for f,t in zip(s['file'].astype(str),s['time']): n+=not(f==last[0] and t-last[1]<=3); last=(f,t)
    return z['dt'].sum()/60,n
def line(name,z):
    m,n=count(z); print('   %-34s %6.2f min %3d | %s'%(name,m,n,'%.2f a minute (%.2f to %.2f)'%(n/m,*H.rng(n,m)) if m>.1 else '-')); return m,n
if __name__=='__main__':
    d=prep(); k=1000*d['MPH']/d['RPM']; roll=d[(k>=14)&d['RPM'].between(1600,2400)&d['L'].between(1.,1.3)]; air=[(0,65,'under 65 F'),(65,80,'65 to 80 F'),(80,95,'80 to 95 F'),(95,200,'over 95 F')]
    print('1. roll-on, 1600 to 2400 rpm, load 1.0 to 1.3, 4th and up, by intake air'); R={}
    for a,b,t in air:
        for g in('cam 21','cam 10','19e/f'): R[t,g]=line('%-11s %s'%(t,g),roll[(roll['g']==g)&(roll['IAT']>=a)&(roll['IAT']<b)])
    for n,T in(('under 80 F',('under 65 F','65 to 80 F')),):
        m=lambda g:[sum(R[t,g][i] for t in T) for i in(0,1)]
        for g in('cam 21','cam 10'):
            (a,x),(b,y)=m(g),m('19e/f'); q=b/(a+b); print('   %s: %s %d in %.2f min, 19e/f %d in %.2f; chance of so few or fewer with 19e/f if the cam did not matter: %.1f %%'%(n,g,x,a,y,b,100*sum(math.comb(x+y,i)*q**i*(1-q)**(x+y-i) for i in range(y+1))))
    z=roll[(roll['g']=='cam 21')&(roll['day']=='7-12 20.18')]; print('   cam 21 after the repairs of June, by air:')
    for a,b,t in air: line('   '+t,z[(z['IAT']>=a)&(z['IAT']<b)])
    print('   days of cam 21 by minutes, incidents:'); z=roll[roll['g']=='cam 21']
    for day,x in z.groupby('day'): line('   '+day,x)
    print('2. 2400 to 3000 rpm, load 1.0 to 1.2, 4th and up'); hot=d[(k>=14)&d['RPM'].between(2400,3000)&d['L'].between(1.,1.2)]
    for a,b,t in air:
        for g in('cam 21','cam 10','19e/f'): line('%-11s %s'%(t,g),hot[(hot['g']==g)&(hot['IAT']>=a)&(hot['IAT']<b)])
    print('3. highway zone by rev'); hw=d[(k>=24)&d['RPM'].between(3100,3600)&d['L'].between(.9,1.15)]
    for r in sorted(CAM): line(r,hw[hw['rev']==r])
