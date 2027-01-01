#!/usr/bin/env python3
"""Row 330: would a boost cut at 20.5 or 21 psi for 0.16 s have acted in the 20.19c / 20.19e logs?  (raw logs are not in the repo)"""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from full_pedal_by_gear_in_logs import rows
if __name__=='__main__':
    T={}; run={}
    for n,x in rows():
        b=x['map']-x['atm']; q=T.setdefault(n,dict(rows=0,top=-99.,over=-99.,s={})); q['rows']+=1; q['top']=max(q['top'],b)
        if x['tgt']>12: q['over']=max(q['over'],b-x['tgt'])
        for lim in(20.5,21.):
            k=(n,lim); r=run.get(k)
            if b+x['atm']>lim+14.4:
                r=run[k]=(r[0],x['f']) if r and r[1]==x['f'] else (x['t'],x['f']); q['s'][lim]=max(q['s'].get(lim,0),round(x['t']-r[0],2))
            else: run[k]=None
    for n,q in T.items(): print(n,'rows',q['rows'],'highest boost %.1f psi, most over the target %.1f'%(q['top'],q['over']),'longest time over the limit, s:',q['s'] or 'never')
