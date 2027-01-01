#!/usr/bin/env python3
"""Row 420: the warm-day zone of score_log.py: made-up logs, and how many minutes it takes to say MORE if the knock of 20.18 (10 in 3.29 minutes) came back.  Needs no raw log."""
import csv,math,os,sys,tempfile
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import score_log as S
from emu_score_log import COL
def log(p,iat,rpm=2700,load=1.1):
    with open(p,'w',newline='') as h:
        w=csv.writer(h); w.writerow(COL)
        for i in range(1500): w.writerow([round(i*.04,2),rpm,rpm*.02,load*rpm/60,-1.4 if i>=500 else 0,0,40,190,iat,8])
ok=[]
def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
with tempfile.TemporaryDirectory() as d:
    o=[]
    for k,a in enumerate(((100,),(80,),(100,2200),(100,2700,1.25))): p=os.path.join(d,'%d.csv'%k); log(p,*a); z=S.read(p,set())[0][-1]; o.append((round(z[0]/60,1),z[2]))
    say('Z1',o==[(1.,1),(0.,0),(0.,0),(0.,0)],'counts at 100 F and 2700 rpm, not at 80 F, 2200 rpm or load 1.25: %s'%o)
M,N=S.ZONES[-1][-3:-1]
def more(m,rate): return sum(math.exp(-rate*m)*(rate*m)**n/math.factorial(n) for n in range(60) if S.verdict(n,m,N,M)[0]=='M')
T={r:next((m/4 for m in range(1,241) if more(m/4,r)>=.8),None) for r in(10/3.29,1.5,.75)}; print('before: %d in %.2f min. Minutes until MORE is said in 4 of 5 cases, by true rate a minute:'%(N,M),{round(k,2):v for k,v in T.items()}); print('wrong MORE after 4 minutes at the old rate: %.1f %%; FEWER without any incident: %s'%(100*more(4,N/M),next((m for m in range(1,600) if S.verdict(0,m,N,M)[0]=='F'),'never')))
say('Z2',T[10/3.29] and T[10/3.29]<=3,'the knock of 20.18 would be noticed within 3 minutes in the zone'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
