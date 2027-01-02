#!/usr/bin/env python3
"""Row 421, log part (needs the raw logs): how fast this car runs through 2200 to 2500 rpm at load 1.0 to 1.3 in each gear, so how fast the cam step of 20.19g (4 degrees in 300 rpm) comes;
and how far the cam was behind when the older maps moved the target at least that fast.  Target from the map of the rev at the logged rpm and airflow load."""
import os,sys
import numpy as np
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_frames,defs,emu_editor_limits as M
CAM=0xDA96C; G=((4.5,6.5,'1st'),(8.5,10.8,'2nd'),(11,13,'3rd'),(15,17,'4th'),(24,26.5,'5th'))      # mph per 1000 rpm, the five heaps in the logs
def cam(rom):
    t=next(t for t in defs.load().tables if t.address==CAM); return np.array(t.x_axis.read(rom)),np.array(t.y_axis.read(rom)),np.array([list(r) for r in t.read(rom)])
def look(c,load,rpm):
    X,Y,V=c; i=np.clip(np.searchsorted(X,load,'right')-1,0,len(X)-2); j=np.clip(np.searchsorted(Y,rpm,'right')-1,0,len(Y)-2); u=np.clip((load-X[i])/(X[i+1]-X[i]),0,1); w=np.clip((rpm-Y[j])/(Y[j+1]-Y[j]),0,1)
    return (V[j,i]*(1-u)+V[j,i+1]*u)*(1-w)+(V[j+1,i]*(1-u)+V[j+1,i+1]*u)*w
if __name__=='__main__':
    d=log_frames.load(); d=d[d.rev.isin(['20.18','20.18a','20.19','20.19b','20.19c','20.19e','20.19f'])]; P=[]; Q=[]
    for (rev,f),x in d.groupby(['rev','file'],observed=True):
        t,r,l,a,acc,ect,mph=[x[k].to_numpy(float) for k in('time','RPM','L','avcs','Accelerator','ECT','MPH')]; n=len(t); k=25
        if n<100: continue
        T=look(cam(M.ROMS[rev]),np.nan_to_num(l),r); ok=(ect>160)&(acc>3)&(r>1300); bad=np.r_[0,np.cumsum(~ok)]; i=np.arange(k,n-k)
        span=t[i]-t[i-k]; good=(bad[i+1]==bad[i-k])&(span>.8)&(span<1.3); i=i[good]; span=span[good]
        rate=(r[i]-r[i-k])/span; dT=(T[i]-T[i-k])/span; g=1000*mph[i]/r[i]; z=(l[i]>=1)&(l[i]<1.3)&(l[i-k]>=.95)&(l[i-k]<1.35)&(r[i]>2100)&(r[i]<2700)&(rate>0); P+=list(zip(g[z][::5],rate[z][::5])); Q+=list(zip(dT,T[i]-a[i],r[i],l[i]))
    P=np.array(P); Q=np.array(Q); print('rpm gained a second at 2100 to 2700 rpm, load 1.0 to 1.3 | the 4 degree step takes (s)')
    for lo,hi,n in G:
        q=P[(P[:,0]>=lo)&(P[:,0]<hi),1]
        if len(q)>20: m,s=np.median(q),np.quantile(q,.95); print('   %s: %4d half-overlapping seconds, median %4.0f, fastest 5 %% %4.0f | %.1f, %.1f'%(n,len(q),m,s,300/m,300/s))
    print('how fast the target moved (degrees a second) | rows | cam behind it: median, 5 % and 95 %  (positive = less advance than asked)')
    for lo,hi in((-40,-15),(-15,-8),(-8,-4),(-4,-2),(-1,1),(2,4),(4,8),(8,15),(15,40)):
        q=Q[(Q[:,0]>=lo)&(Q[:,0]<hi),1]; print('   %4d to %3d | %7d | %+.1f  %+.1f  %+.1f'%(lo,hi,len(q),np.median(q),*np.quantile(q,(.05,.95))))
