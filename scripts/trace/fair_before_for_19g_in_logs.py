#!/usr/bin/env python3
"""Row 432: score_log.py compares a new log with minutes and incidents counted in older revs, in zones of logged load = 60 x MAF / rpm.  The airflow curve has changed since, so the same driving lands at another logged load.
The old logs are counted again with each row's MAF re-worked from its own sensor volts to the curve of 20.19f and of 20.19g.  Needs the raw logs."""
import csv,glob,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import score_log as Z,mixture_before_19g_in_logs as C,emu_editor_limits as M
LOGS='/home/dean/personal/ae6l600l/logs/'; T=C.T; RD=csv.DictReader
def curve(n):
    if n not in C.CUR: v=T.read(M.ROMS[n]); C.CUR[n]=([float(x) for x in T.axes[0].read(M.ROMS[n])],[float(x) for x in (v[0] if isinstance(v[0],(list,tuple)) else v)])
def rev(d): return re.search(r'20\.1\d[a-g]?',os.path.basename(d)).group()
def one(k):
    d,to=k; n=rev(d); curve(n)
    class R(RD):
        def __next__(s):
            r=super().__next__()
            if to and r.get('MAF(V)'):
                try: v=float(r['MAF(V)']); r['MAF']=float(r['MAF'])*C.air(to,v)/C.air(n,v) if v>1.2 else r['MAF']
                except (ValueError,TypeError): pass
            return r
    Z.csv.DictReader=R; seen=set(); o=[[0.,0] for _ in Z.ZONES]
    for f in Z.files([d]):
        z=Z.read(f,seen)
        if z:
            for a,b in zip(o,z[0]): a[0]+=b[0]/60; a[1]+=b[2]
    return n,to,o
if __name__=='__main__':
    D=[d for d in glob.glob(LOGS+'*20.1[89]*') if rev(d) in('20.18a','20.19','20.19b','20.19c','20.19e')]; W=(None,'20.19f','20.19g'); size=lambda d:sum(os.path.getsize(f) for f in Z.files([d]))
    with Pool(9) as p: Q=p.map(one,sorted([(d,t) for d in D for t in W],key=lambda k:-size(k[0])),1)
    SRC=(('20.19','20.19b','20.19c','20.19e'),('20.19e',),('20.19e',),('20.18a','20.19','20.19b','20.19c'))
    print('zone | before in score_log.py: minutes, incidents | counted now: as logged | with the curve of 20.19f | of 20.19g')
    for i,z in enumerate(Z.ZONES):
        c=[[sum(o[i][j] for n,t,o in Q if n in SRC[i] and t==w) for j in(0,1)] for w in W]; print('  ',z[0],'| %.1f %d |'%(z[9],z[10]),' | '.join('%.1f min %d, %.2f a minute'%(a,b,b/a if a else 0) for a,b in c))
