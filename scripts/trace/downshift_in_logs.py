#!/usr/bin/env python3
"""Row 534: how soon boost comes after a downshift, and after the same press without one, raw logs of 20.19c, e, f (not in the repo).  Gear from km/h per 1000 rpm (steady within 5 % for 0.3 s; the clutch-down time and a blip are left out by that).
Press: pedal passes 10 % and stays over 20 % from 0.4 to 1.5 s later (hardly any press in these logs stays over 40 %).  Downshift: a steady gear at least 18 % higher within the 3 s before the press.  Also counted: blips (pedal over 40 % for under 0.4 s with the clutch down).   downshift_in_logs.py"""
import csv,glob,os,re,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
def one(f):
    R=[]; o=[]; blips=0
    for q in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(q[x]) for x in('time','RPM','MPH','Accelerator','MAP','ATM(psi)','Timing')])
        except Exception: pass
    ra=[r[2]*1609/max(r[1],1) for r in R]; i=90
    def steady(n):
        m=n
        while m>0 and R[n][0]-R[m][0]<.3: m-=1
        w=ra[m:n+1]; return st.median(w) if w and max(w)<1.05*min(w) else None
    while i<len(R)-160:
        t=R[i][0]
        if R[i-1][3]<10<=R[i][3] and R[i][2]>20:
            w=[r for r in R[i:i+160] if r[0]-t<1.5]; top=next((r[0]-t for r in w if r[3]<10),9)
            if max(r[3] for r in w)>40 and top<.4: blips+=1
            mid=[r[3] for r in w if r[0]-t>=.4]
            if mid and min(mid)>20:
                e=next(n for n in range(i,i+160) if R[n][0]-t>=1.2); new=steady(e); G=[(n,steady(n)) for n in range(i-80,i) if t-R[n][0]<3]; G=[(n,g) for n,g in G if g]
                if new and G:
                    was=[x for x in G if x[1]>1.18*new]; kind='downshift' if was else 'no shift' if all(abs(x[1]-new)<.07*new for x in G) and len(G)>20 else None
                    if kind:
                        z=[r for r in R[i:i+400] if r[0]-t<4]; end=next((r[0]-t for r in z if r[0]-t>.4 and r[3]<20),4); eq=next((r for r in z if r[0]-t>=.5),z[-1])
                        o.append((kind,new,R[i][2],eq[1],R[i-1][4]-R[i][5],*[next((r[0]-t for r in z if r[0]-t<end and r[4]-r[5]>=x),None) for x in(0,5,10)],t-R[max(was)[0]][0] if was else 0.,was[-1][1] if was else new,st.fmean(mid),f.split('/')[-2])); i=e
        i+=1
    return o,blips
if __name__=='__main__':
    F=[f for f in sorted(glob.glob(C.LOGS+'**/log0*.csv',recursive=True)) if '_stale' not in f and re.search(r'20\.19[cef]',f)]
    with Pool(3) as p: Y=p.map(one,F,2)
    X=[x for o,_ in Y for x in o]; D=[x for x in X if x[0]=='downshift']
    print(len(X),'presses held over 20 %:',len(D),'within 3 s of a downshift; blips:',sum(b for _,b in Y))
    md=lambda v: '%.2f (%d)'%(st.median(v),len(v)) if len(v)>2 else '- (%d)'%len(v)
    print('rpm 0.5 s into the press | presses | mean pedal | pressure before, psi | seconds from the press to 0, 5, 10 psi: median (count) | old gear left to press')
    for kind in('no shift','downshift'):
        for a,b in((1500,2500),(2500,3000),(3000,3500),(3500,4200),(4200,6000)):
            q=[x for x in X if x[0]==kind and a<=x[3]<b]
            if q: print(kind,'%d-%d | %d | %.0f | %.1f | %s | %.2f'%(a,b,len(q),st.median(x[10] for x in q),st.median(x[4] for x in q),', '.join(md([x[n] for x in q if x[n] is not None]) for n in(5,6,7)),st.median(x[8] for x in q)))
    print('each downshift: km/h per 1000 rpm before > after, mph, rpm, pedal, seconds to 0, 5, 10 psi, old gear left to press')
    for x in D: print('  %.1f > %.1f | %.0f mph %.0f rpm pedal %.0f | %s | %.2f | %s'%(x[9],x[1],x[2],x[3],x[10],' '.join('-' if v is None else '%.2f'%v for v in x[5:8]),x[8],x[11]))
