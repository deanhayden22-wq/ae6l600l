#!/usr/bin/env python3
"""Row 546: total correction (AFC + AFL) in closed loop in the raw logs of 20.18 to 20.19f against the limits of P0171 and P0172 (0x0AB56C / 0x0AB580 by airflow, 1.40 to 1.265 and 0.60 to 0.73).  The program smooths and wants 50 s in five steps; here 10 s means are used.   trims_against_code_limits.py"""
import collections,csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C,desc_types as T,emu_editor_limits as M
r=M.ROMS['20.19e']; X,LEAN=(lambda t:(t['axes']['x'],t['values']))(T.read_table(r,0xAB56C)); RICH=T.read_table(r,0xAB580)['values']
def at(v,g): g=max(X[0],min(X[-1],g)); i=min(len(X)-2,next((k for k in range(len(X)-1) if X[k+1]>=g),0)); return v[i]+(v[i+1]-v[i])*(g-X[i])/(X[i+1]-X[i])
def one(f):
    v=re.search(r'20\.1[89][a-h]?',f)[0]; w=[]; o=[]
    for q in csv.DictReader(open(f,errors='replace')):
        try: t,a,l,g,e,cl,rpm=[float(q[x]) for x in('time','AFC','AFL','MAF','ECT','CL/OL','RPM')]
        except Exception: continue
        if cl!=8 or e<158 or rpm<500: w=[]; continue
        if w and t-w[-1][0]>1: w=[]
        w.append((t,a+l,g,rpm))
        if t-w[0][0]>=10: m=st.fmean(x[1] for x in w); g=st.fmean(x[2] for x in w); o.append((v,m,g,100*(at(LEAN,g)-1)-m,m-100*(at(RICH,g)-1),st.fmean(x[3] for x in w),os.path.basename(os.path.dirname(f)))); w=[]
    return o
if __name__=='__main__':
    F=[f for f in sorted(glob.glob(C.LOGS+'**/log0*.csv',recursive=True)) if '_stale' not in f and re.search(r'20\.1[89]',f)]
    with Pool(3) as p: Y=[x for o in p.imap(one,F,2) for x in o]
    print(len(Y),'stretches of 10 s in warm closed loop'); G=collections.defaultdict(list); [G[y[0]].append(y) for y in Y]
    print('revision | stretches | total correction %: 1 % lowest, middle, 1 % highest | least room to P0171, to P0172 (points)')
    for v in sorted(G): q=sorted(y[1] for y in G[v]); print(v,'|',len(q),'| %+.1f %+.1f %+.1f | %.1f %.1f'%(q[len(q)//100],q[len(q)//2],q[-1-len(q)//100],min(y[3] for y in G[v]),min(y[4] for y in G[v])))
    for n,i in(('P0171',3),('P0172',4)):
        print('closest to',n); [print('   %.1f points left: %+.1f %% at %.1f g/s, %.0f rpm, %s %s'%(y[i],y[1],y[2],y[5],y[0],y[6])) for y in sorted(Y,key=lambda y:y[i])[:4]]
