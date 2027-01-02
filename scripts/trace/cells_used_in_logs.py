#!/usr/bin/env python3
"""Row 481: how long the car spends in each cell of the main maps, from the raw logs of 20.19c, 20.19e and 20.19f (logs not in the repo; path in LOGS).  Warm engine (160 F and more).  A row counts for the nearest cell.  Load is worked out as the ECU does it: airflow, "Engine Load Compensation" of the file the car ran, then the lag (scripts/ecu_load.py).
Writes docs/cells-used-in-logs.md.  Cells 20.19f or 20.19g change against 20.19e are marked."""
import csv,glob,os,re,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs
LOGS='/home/dean/personal/ae6l600l/logs/'; OUT=os.path.join(H,'..','..','docs','cells-used-in-logs.md'); ROM={v:open(os.path.join(H,'..','..','rom','AE5L600L 20g rev %s.bin'%v),'rb').read() for v in('20.19c','20.19e','20.19f','20.19g')}
DF=defs.load(); A=lambda n,v:[a.read(ROM[v]) for a in DF.get(n).axes]
MAPS=(('timing','Base Timing Primary Non-Cruise','Base timing','load','rpm','other timing maps on the same axes: Reference twins, Knock Correction Advance Max'),('fuel','Primary Open Loop Fueling (KCA Alternate Mode)','Open loop fuel','load','rpm','only rows in open loop'),('cam','Intake Cam Advance Angle Non-Cruise (AVCS)','Intake cam','load','rpm',''),
 ('boost','Target Boost_','Boost target','torque request','rpm','also Initial and Max Wastegate Duty if their axes are the same'),('pedal','Requested Torque (Accelerator Pedal) SI-DRIVE Sport','Pedal map','pedal %','rpm',''),('plate','Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)','Throttle plate map','share of full torque','rpm',''),('maf','MAF Sensor Scaling','Airflow curve','sensor V',None,''))
COMP='Engine Load Compensation Non-Cruise (MP)'; BASE='Requested Torque Base (RPM)'
def pos(X,v):
    v=min(max(v,X[0]),X[-1]); i=0
    while i<len(X)-2 and X[i+1]<v: i+=1
    return i,(v-X[i])/(X[i+1]-X[i])
def near(X,v): i,w=pos(X,v); return i+(w>=.5)
def two(z,X,Y,x,y):
    i,w=pos(X,x); j,u=pos(Y,y); return (z[j][i]*(1-w)+z[j][i+1]*w)*(1-u)+(z[j+1][i]*(1-w)+z[j+1][i+1]*w)*u
K=('time','RPM','load','MAF(V)','MAP','Accelerator','RQTQ','CL/OL','ECT')
def one(f):
    v=re.search(r'20\.19([cef])',f); o={m[0]:defaultdict(float) for m in MAPS}
    if not v: return f,None,0.
    v='20.19'+v[1]; AX={m[0]:A(m[1],v) for m in MAPS}; c=DF.get(COMP); CX,CY=A(COMP,v); cz=c.read(ROM[v]); bx=A(BASE,v)[0]; bz=DF.get(BASE).read(ROM[v]); bz=bz[0] if isinstance(bz[0],list) else bz; lag=None; last=None; tot=0.
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd)
        try: ix=[hd.index(k) for k in K]
        except ValueError:
            try: ix=[hd.index(k) if k!='load' else -1 for k in K]
            except ValueError: return f,None,0.
        for r in rd:
            try: t,rpm,ld,mv,mp,ped,rq,ol,ect=[float(r[i]) if i>=0 else None for i in ix]
            except (ValueError,IndexError): last=None; continue
            if ld is None: ld=float(r[hd.index('MAF')])*60/max(rpm,1.)
            dt=t-last if last is not None else 0.; last=t
            if not 0<dt<.3: dt=0.; lag=None
            x=ld*(1+two(cz,CX,CY,mp-14.7,rpm)/100);   # the table is shown in percent over psi above sea level
            lag=x if lag is None else lag+(1-(1-.09)**(rpm/60*2*dt))*(x-lag)
            if ect<160 or rpm<500 or not dt: continue
            tot+=dt; i,w=pos(bx,rpm); b=bz[i]*(1-w)+bz[i+1]*w
            for m,(a,y) in {'timing':(lag,rpm),'cam':(lag,rpm),'boost':(rq,rpm),'pedal':(ped,rpm),'plate':(rq/b,rpm),**({'fuel':(lag,rpm)} if ol==10. else {})}.items(): X,Y=AX[m]; o[m][near(X,a),near(Y,y)]+=dt
            o['maf'][near(AX['maf'][0],mv),0]+=dt
    return f,{k:dict(d) for k,d in o.items()},tot
def files(): return [f for f in sorted(glob.glob(LOGS+'*20.19[cef]*/**/log0*.csv',recursive=True)) if '_stale' not in f]
def num(s): return '·' if not s else '<1' if s<1 else '%d'%s if s<9999 else '%dk'%(s/1000)
def main():
    S={m[0]:defaultdict(float) for m in MAPS}; T=0.; n=0
    with Pool(9) as p:
        for f,o,t in p.imap_unordered(one,files(),1):
            if o is None: print('left out',f); continue
            n+=1; T+=t
            for k,d in o.items():
                for c,s in d.items(): S[k][c]+=s
    L=['# Which cells of the main maps the car really uses','','Made by `scripts/trace/cells_used_in_logs.py` from %d raw logs of 20.19c, 20.19e and 20.19f, %.1f hours with a warm engine. Numbers are **seconds**; a dot is never.'%(n,T/3600),'A row counts for the nearest cell. The ECU blends up to four cells, so the neighbours of a used cell still have some effect.','Load is the ECU\'s own load, not the log column.','','**Bold** = the value of this cell differs between 20.19e and 20.19g.','','* Under about 10 seconds in a cell, a log cannot tell you whether an edit there was good.','* The maps exist twice (Cruise and Non-Cruise). Time is not split between the two.','']
    rep=[]
    for k,nm,title,xn,yn,note in MAPS:
        t=DF.get(nm); e,g=t.read(ROM['20.19e']),t.read(ROM['20.19g']); ax=A(nm,'20.19e'); L+=['## %s: "%s"'%(title,nm),'']+([note[0].upper()+note[1:]+'.',''] if note and k!='boost' else [])
        if k=='maf':
            L+=['| '+xn+' | seconds |','|---|---|']; f=lambda v:v[0] if isinstance(v[0],list) else v; e,g=f(e),f(g)
            for i,x in enumerate(ax[0]): s=num(S[k].get((i,0))); L.append('| %.2f | %s |'%(x,'**%s**'%s if abs(e[i]-g[i])>1e-6 else s))
            ch=[S[k].get((i,0),0.) for i in range(len(ax[0])) if abs(e[i]-g[i])>1e-6]; tot=len(ax[0]); us=sum(S[k].get((i,0),0)>=10 for i in range(tot))
        else:
            X,Y=ax; L+=['| rpm \\ %s | '%xn+' | '.join('%g'%round(x,2) for x in X)+' |','|'+'---|'*(len(X)+1)]; ch=[]; tot=len(X)*len(Y); us=0
            for j,y in enumerate(Y):
                row=[]
                for i in range(len(X)):
                    s=S[k].get((i,j),0.); us+=s>=10; d=abs(e[j][i]-g[j][i])>1e-4; row.append('**%s**'%num(s) if d else num(s)); ch+=[s]*d
                L.append('| %d | '%y+' | '.join(row)+' |')
        x='%d of %d cells were used for 10 seconds or more.'%(us,tot)+(' 20.19g changes %d cells against 20.19e; %d of them were used for 10 seconds or more.'%(len(ch),sum(s>=10 for s in ch)) if ch else ''); L+=['',x,'']; rep.append('%s: %s'%(title,x))
    open(OUT,'w').write('\n'.join(L).rstrip()+'\n'); print('%d logs, %.1f h'%(n,T/3600)); print('\n'.join(rep))
if __name__=='__main__': main()
