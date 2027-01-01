#!/usr/bin/env python3
"""Row 420: minutes and incidents of the warm-day zone of score_log.py (last entry of ZONES) in the raw logs, by rev.  Needs the raw logs."""
import glob,os,re,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import score_log as S
LOGS=sorted(x for x in glob.glob('/home/dean/personal/ae6l600l/logs/*/log0*.csv') if '/_' not in x and '/wot' not in x); seen=set(); Q={}
for f in LOGS:
    m=re.search(r'(20\.\d+[a-e]?)',f.split('/')[-2]); z=S.read(f,seen)
    if z: q=Q.setdefault(m.group(1) if m else '?',[0.,0]); q[0]+=z[0][-1][0]/60; q[1]+=z[0][-1][2]
for k,(m,n) in sorted(Q.items()):
    if m>.05: print('   %-7s %5.2f min %3d incidents'%(k,m,n))
G=('20.18a','20.19','20.19b','20.19c'); print('20.18a to 20.19c: %.2f min, %d incidents'%(sum(Q.get(k,[0,0])[0] for k in G),sum(Q.get(k,[0,0])[1] for k in G)))
