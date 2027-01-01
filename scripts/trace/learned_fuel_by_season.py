#!/usr/bin/env python3
"""Row 422 (needs the raw logs): learned fuel AFL and the live correction AFC in closed loop, by day and airflow.  The learned cell for 6 to 23 g/s is one (item 116): does the error at 8 to 12 g/s reach the fuel at 12 to 23?
Need = AFL + AFC: what the front sensor asks for.  If AFL is right for an airflow, AFC is 0 there.  Warm, closed loop (CL/OL 8), airflow steady within 15 % for a second, pedal down."""
import os,sys
import numpy as np,pandas as pd
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_frames
REV=['20.18','20.18a','20.19','20.19b','20.19c','20.19e','20.19f']; B=[6,8,10,12,16,23]; NAME=['6-8','8-10','10-12','12-16','16-23']
def steady():
    d=log_frames.load(); d=d[d.rev.isin(REV)]; g=d.groupby('file',observed=True)['MAF']; hi=g.transform(lambda s:s.rolling(25).max()); lo=g.transform(lambda s:s.rolling(25).min())
    d=d[(hi<1.15*lo)&(d.ECT>170)&(d['CL/OL']==8)&(d.Accelerator>1)&(d.MPH>10)].copy(); d['day']=d['file'].astype(str).str.replace('/.*','',regex=True); d['bin']=pd.cut(d.MAF,B,labels=NAME); d['need']=d.AFL+d.AFC; return d
if __name__=='__main__':
    d=steady(); q=d.dropna(subset=['bin']); T={k:q.groupby(['day','bin'],observed=True)[k].mean().unstack() for k in('AFL','AFC','need')}; n=q.groupby(['day','bin'],observed=True).size().unstack(fill_value=0); I=q.groupby('day').IAT.median()
    O=sorted(T['AFL'].index,key=lambda s:tuple(map(int,s.split()[0].split('-')))+(s.split()[1]=='2',))
    print('day, rev | air F | minutes at',*NAME,'| AFL | live correction AFC at',*NAME,'| need at 8-12, 16-23')
    for x in O: print('%-20s | %3.0f |'%(x,I[x]),' '.join('%4.1f'%(v/1500) for v in n.loc[x]),'| %+5.1f |'%q[q.day==x].AFL.median(),' '.join('%+5.1f'%v for v in T['AFC'].loc[x]),'| %+5.1f %+5.1f'%(T['need'].loc[x,['8-10','10-12']].mean(),T['need'].loc[x,'16-23']))
    c=q[q.rev=='20.19c']; S=c[~c.day.str.startswith('11')]; W=c[c.day.str.startswith('11')]
    print('the same file 20.19c, July 29 to August 22 against November 20 |',*NAME)
    for k in('AFL','AFC','need'):
        a=S.groupby(['day','bin'],observed=True)[k].mean().unstack().median(); b=W.groupby('bin',observed=True)[k].mean(); print('   %-4s summer'%k,' '.join('%+5.1f'%v for v in a),'| winter',' '.join('%+5.1f'%v for v in b),'| change',' '.join('%+5.1f'%v for v in b-a))
    print('12-9, by file (several days): AFL median in the cell, air, AFC at 8-12 and 16-23')
    for f,x in q[q.day.str.startswith('12-9')].groupby('file',observed=True): print('  ',str(f)[-11:-4],'%5.1f min | %+5.1f to %+5.1f | %3.0f F | %+4.1f %+4.1f'%(len(x)/1500,*x.AFL.quantile([.05,.95]),x.IAT.median(),x[x.bin.isin(['8-10','10-12'])].AFC.mean(),x[x.bin=='16-23'].AFC.mean()))
