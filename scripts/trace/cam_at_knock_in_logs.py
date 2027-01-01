#!/usr/bin/env python3
"""Row 378: cam angle (column avcs) against the cam map of the file that was on the car, at every knock step (FBKC or FLKC down, 1 s apart) and at calm load rises in the same cells.
Map from logged rpm and load (Non-Cruise and Cruise are equal).  over = logged cam - map value.  All logs of 20.18 to 20.19e."""
import csv,glob,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,tested_cells_in_logs as T
t=defs.load().get('Intake Cam Advance Angle Non-Cruise (AVCS)'); ROOT=os.path.join(H,'..','..','rom'); G={}
def cam(v,l,r):
    if v not in G: b=open(os.path.join(ROOT,'AE5L600L 20g rev %s.bin'%v),'rb').read(); G[v]=(t.x_axis.read(b),t.y_axis.read(b),t.read(b))
    X,Y,V=G[v]; i,f=T.ix(X,l); j,g=T.ix(Y,r); return (V[j][i]*(1-f)+V[j][i+1]*f)*(1-g)+(V[j+1][i]*(1-f)+V[j+1][i+1]*f)*g
def rd(f):
    v=re.search(r'20\.1[89][a-e]?',f).group(); L=[]; o=[]; last=-9
    for r in csv.DictReader(open(f,errors='replace')):
        try: L.append([float(r[k]) for k in('time','RPM','MAF','FBKC','FLKC','IAT','Timing','avcs','ECT')])
        except Exception: pass
    for i in range(20,len(L)):
        a,b=L[i-1],L[i]; l=60*b[2]/b[1] if b[1]>600 else 0
        if not(.8<=l<3.2) or not 1500<=b[1]<5500 or b[8]<160 or not 0<b[0]-a[0]<.5: continue
        j=i
        while j>i-20 and L[j][0]>b[0]-.5: j-=1
        l0=60*L[j][2]/max(600,L[j][1]); rise=l-l0>.15; k=(b[3]<a[3]-.1 or b[4]<a[4]-.1) and b[0]-last>1
        if k: last=b[0]
        m=min(L[max(0,i-20):i],key=lambda x:abs(x[0]-b[0]+.15))                                        # the burn that knocked is a moment before the step
        lm=60*m[2]/max(600,m[1])
        if k or i%5==0: o.append((v,k,rise,int(b[1]//500),int(l/.3),m[7]-cam(v,lm,m[1]),m[7],m[6],(b[0]-a[0])))
    return o
if __name__=='__main__':
    F=[f for f in glob.glob('/home/dean/personal/ae6l600l/logs/*20.1[89]*/**/log0*.csv',recursive=True)]
    with Pool(11) as p: R=[x for l in p.map(rd,F,1) for x in l]
    md=lambda v:sorted(v)[len(v)//2] if v else float('nan'); q=lambda v,p:sorted(v)[int(p*len(v))] if v else float('nan')
    print('revs, load rising | knock steps, calm samples | cam over the map at the knock: middle, upper tenth, share over +3 | calm in the same cells (weighted): middle, upper tenth, share over +3 | timing knock, calm')
    for n,rv in(('20.18',('20.18',)),('20.18a to 20.19e',('20.18a','20.19','20.19a','20.19b','20.19c','20.19e')),('20.19c',('20.19c',)),('20.19e',('20.19e',))):
        for rise in(0,1):
            K=[x for x in R if x[0] in rv and x[1] and x[2]==rise]; cells={}
            for x in K: cells[x[0],x[3],x[4]]=cells.get((x[0],x[3],x[4]),0)+1
            C={}
            for x in R:
                if not x[1] and x[2]==rise and (x[0],x[3],x[4]) in cells: C.setdefault((x[0],x[3],x[4]),[]).append(x)
            W=[]; TW=[]
            for c,w in cells.items():
                s=sorted(C.get(c,[]),key=lambda x:x[5])
                if len(s)>=10: W+=[s[int((h+.5)/200*len(s))][5] for h in range(200) for _ in range(w)]; TW+=[md([x[7] for x in s])]*w
            k=[x[5] for x in K]
            if len(k)>4 and W: print('   %-17s %-7s | %3d %6d | %+.1f %+.1f %2.0f %% | %+.1f %+.1f %2.0f %% | %.1f %.1f'%(n,'rising' if rise else 'steady',len(k),sum(map(len,C.values())),md(k),q(k,.9),100*sum(x>3 for x in k)/len(k),md(W),q(W,.9),100*sum(x>3 for x in W)/len(W),md([x[7] for x in K]),md(TW)))
