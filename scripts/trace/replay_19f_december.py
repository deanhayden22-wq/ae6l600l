#!/usr/bin/env python3
"""Row 395: every knock step (fall of FBKC, or of FLKC by a full 1.0) in the 12-9 logs, and the 4 s before it, fed to the whole program with 20.19e and with the staged 20.19f (emu_staged_19f.py).
How much less timing and cam does 20.19f give at the moment of the knock?  Needs the raw logs; IAM 1.0, knock feedback not simulated."""
import csv,glob,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import log_replay as LR,emu_staged_19f as F
LOGS=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/12-9 20.19e/log0*.csv')); N=('20.19e','20.19f staged')
def steps(f):
    L=LR.load(f); o=[]; close=-9.
    for i,r in enumerate(L):
        if r['Accelerator']<1.: close=r['time']                                                  # column is in volts: under 1.0 the pedal is closed
        if i<110 or r['RPM']<500: continue
        p=L[i-1]; a=p['FBKC']-r['FBKC']; b=p['FLKC']-r['FLKC']
        if a>.2 or .95<b<1.05: o.append((f,i,'FBKC' if a>.2 else 'FLKC',max(a,b),r['time']-close<1.5))
    return o,len(L)
def one(k):
    f,i,what,size,lift=k; L=LR.load(f,i-100,101)
    for r in L: r['mrp']=r['MAP']-r['ATM(psi)']
    o={}
    for n in N:
        for r,x,R in LR.replay(n,L,trims=True,rom=F.M.ROMS[n],warm=6000): pass
        o[n]=(x['Timing'],R.e.f(0x9244),x['load'],x['gear'],dict(R.e.bad))
    r=L[-1]; return k,r,o
if __name__=='__main__':
    with Pool(11) as p:
        K=[x for o,_ in p.map(steps,LOGS,1) for x in o]; Z=p.map(one,K,1)
    print('steps found:',len(K),'| within 1.5 s of a closed pedal:',sum(k[4] for k in K)); print('log row kind size | rpm, ECU load, gear, intake F | logged timing without knock feedback, 20.19e, 20.19f | less timing, less cam | after a lift'); g=[]
    for k,r,o in Z:
        a,b=o[N[0]],o[N[1]]; d,c=a[0]-b[0],a[1]-b[1]; g.append((r['RPM'],a[2],a[3],d,c,k[4],r['Timing']-r['FBKC']-r['FLKC']-a[0]))
        print('  %s %6d %s %.2f | %4.0f %.2f %d %3.0f | %5.1f %5.1f %5.1f | %4.2f %4.1f |%s'%(os.path.basename(k[0])[3:7],k[1],k[2],k[3],r['RPM'],a[2],a[3],r['IAT'],r['Timing']-r['FBKC']-r['FLKC'],a[0],b[0],d,c,' lift' if k[4] else ''))
    def grp(t,c):
        q=[x for x in g if c(x)]; print('%s: %d steps | less timing %s | less cam %s | touched at all %d'%(t,len(q),'%.2f on average'%(sum(x[3] for x in q)/max(1,len(q))),'%.1f'%(sum(x[4] for x in q)/max(1,len(q))),sum(x[3]>.1 or x[4]>.3 for x in q)))
    grp('highway, 3100 to 3600 rpm, load .9 to 1.2',lambda x:3100<=x[0]<=3600 and .9<=x[1]<=1.2); grp('pull-away, 1500 to 2500 rpm, load .95 to 1.35',lambda x:1500<=x[0]<=2500 and .95<=x[1]<=1.35)
    grp('the rest',lambda x:not(3100<=x[0]<=3600 and .9<=x[1]<=1.2) and not(1500<=x[0]<=2500 and .95<=x[1]<=1.35)); m=sorted(abs(x[6]) for x in g); print('replay against logged timing: half of the rows within %.1f degrees, nine in ten within %.1f'%(m[len(m)//2],m[len(m)*9//10]))
    print('functions that did not run:',[o[n][4] for _,_,o in Z for n in N if o[n][4]][:3] or 'none')
