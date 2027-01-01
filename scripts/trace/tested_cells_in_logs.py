#!/usr/bin/env python3
"""Row 352: for each table that changed from 20.19c to 20.19e: how long the 20.19e raw logs (not in the repo) were in the changed part, and does the log follow the new value or the old one?
At every row both versions of the table are read between the cells (bilinear), at the logged rpm and the logged torque request / pedal / load.  'In the changed part' = the two differ by more than the given step."""
import csv,glob,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M
D=defs.load(); A,B=M.ROMS['20.19c'],M.ROMS['20.19e']
def tab(name,rom):
    t=D.get(name); return [list(a.read(rom)) for a in t.axes],t.read(rom)
def ix(X,x):
    if x<=X[0]: return 0,0.
    if x>=X[-1]: return len(X)-2,1.
    i=max(j for j in range(len(X)-1) if X[j]<=x); return i,(x-X[i])/(X[i+1]-X[i])
def look(t,x,y):
    (X,Y),v=t; i,f=ix(X,x); j,g=ix(Y,y); return (v[j][i]*(1-f)+v[j][i+1]*f)*(1-g)+(v[j+1][i]*(1-f)+v[j+1][i+1]*f)*g
# name, x column, least difference, logged column that should follow (None: nothing logged), when it counts
T=(('Target Boost_','RQTQ',.5,'Trgt_Boost',lambda r:r['RQTQ']>200),('Max Wastegate Duty_','RQTQ',1.,None,lambda r:r['RQTQ']>200),('Initial Wastegate Duty_','RQTQ',1.,'wgdc',lambda r:r['RQTQ']>200),
   ('Requested Torque (Accelerator Pedal) SI-DRIVE Sport','Accelerator',5.,'RQTQ',lambda r:r['Accelerator']>20),('Intake Cam Advance Angle Non-Cruise (AVCS)','load',.5,'avcs',lambda r:r['ECT']>150 and r['load']>.5),
   ('Primary Open Loop Fueling (KCA Alternate Mode)','load',.1,'FFB',lambda r:r['ECT']>160 and r['CL/OL']==10))
TAB={n:(tab(n,A),tab(n,B)) for n,*_ in T}
LOGS='/home/dean/personal/ae6l600l/logs/*20.19%s*/**/log0*.csv'
KEY=('time','FFB','RPM','MPH','MAF','Accelerator','RQTQ','ATM(psi)','MAP','Trgt_Boost','CL/OL','FLKC','FBKC','avcs','wgdc','ECT','IPW','Timing')
def read(f):
    o={n:[] for n,*_ in T}; p=None; top=[]; tot=0
    for q in csv.DictReader(open(f,errors='replace')):
        try: r={k:float(q[k]) for k in KEY}
        except Exception: continue
        dt=r['time']-p if p is not None else 0; p=r['time']
        if not 0<dt<.3 or r['RPM']<700: continue
        r['load']=r['MAF']*60/r['RPM']; tot+=dt; top.append((r['MAP']-r['ATM(psi)'],r['RPM'],r['load']))
        for n,x,d,c,ok in T:
            if not ok(r): continue
            a,b=(look(t,r[x],r['RPM']) for t in TAB[n])
            if abs(a-b)>=d: o[n].append((dt,a,b,r[c] if c else None,r['RPM'],r[x],r['MAP']-r['ATM(psi)'],r['FBKC'],r['FLKC']))
    return os.path.basename(os.path.dirname(f)),o,tot,(max(top) if top else None),max(top,key=lambda q:q[1]) if top else None
def same(f):
    """In the cells that changed, both tunes: knock events (FBKC or FLKC steps down by more than 0.2), open loop share, cam angle."""
    o={k:[0.,0,0.] for k in('cam','ol')}; p=q0=None; c=[0.,0]; runs=[]; run=0.; pk=(0,)
    for q in csv.DictReader(open(f,errors='replace')):
        try: r={k:float(q[k]) for k in KEY}
        except Exception: continue
        dt=r['time']-p if p is not None else 0; p=r['time']
        if not 0<dt<.3 or r['RPM']<700 or r['ECT']<160: q0=r; continue
        l=r['MAF']*60/r['RPM']; kn=bool(q0) and r['FBKC']<q0['FBKC']-.2 and r['FBKC']<0 or bool(q0) and -3<r['FLKC']-q0['FLKC']<-.2 and r['FLKC']<0; q0=r
        x=TAB[T[4][0]]; 
        if l>.5 and abs(look(x[0],l,r['RPM'])-look(x[1],l,r['RPM']))>=.5: o['cam'][0]+=dt; o['cam'][1]+=kn; o['cam'][2]+=dt*r['avcs']
        x=TAB[T[5][0]]
        if abs(look(x[0],l,r['RPM'])-look(x[1],l,r['RPM']))>=.1: o['ol'][0]+=dt; o['ol'][1]+=dt*(r['CL/OL']==10)
        b=r['MAP']-r['ATM(psi)']
        if r['Accelerator']>60 and r['RPM']>2500 and b>12: run+=dt; pk=max(pk,(b,r['RPM'],r['Trgt_Boost'],r['wgdc']))
        else:
            if run>.5: runs.append((round(run,1),*[round(v,1) for v in pk]))
            run=0.; pk=(0,)
    return '19e' if '20.19e' in f else '19c',o,runs
def all_():
    with Pool(8) as p: return p.map(read,sorted(glob.glob(LOGS%'e',recursive=True)),1),p.map(same,sorted(glob.glob(LOGS%'[ce]',recursive=True)),1)
if __name__=='__main__':
    Z,Y=all_(); print('%.0f minutes of 20.19e in %d logs; highest boost %s psi at %s rpm; highest rpm %.0f'%(sum(z[2] for z in Z)/60,len(Z),*('%.1f %.0f'%max(z[3][:2] for z in Z if z[3])).split(),max(z[4][1] for z in Z if z[4])))
    for n,x,d,c,_ in T:
        v=[q for z in Z for q in z[1][n]]; s=sum(q[0] for q in v)
        if not v: print('  ',n,'| never in the changed part'); continue
        m=lambda i:st.median(q[i] for q in v); print('  ',n,'| %.1f s | rpm %.0f to %.0f, %s %.2f to %.2f, boost up to %.1f | old value %.1f, new %.1f'%(s,min(q[4] for q in v),max(q[4] for q in v),x,min(q[5] for q in v),max(q[5] for q in v),max(q[6] for q in v),m(1),m(2)),end='')
        if c: near=sum(q[0] for q in v if abs(q[3]-q[2])<abs(q[3]-q[1])); print(', log %.1f (%s) | nearer to the new value %.0f %% of the time | log minus new, middle %+.1f'%(m(3),c,100*near/s,st.median(q[3]-q[2] for q in v)),end='')
        print(' | rows with FBKC or FLKC under 0: %d of %d'%(sum(q[7]<0 or q[8]<0 for q in v),len(v)))
    for t in('19c','19e'):
        g=lambda k,i:sum(y[1][k][i] for y in Y if y[0]==t); print('  20.%s | changed cam cells: %.0f min, cam %.1f degrees, %d knock steps = %.2f a minute | changed open-loop cells: %.0f min'%(t,g('cam',0)/60,g('cam',2)/g('cam',0),g('cam',1),60*g('cam',1)/g('cam',0),g('ol',0)/60))
        print('       pedal over 60 %, boost over 12 psi, over 2500 rpm: seconds, highest boost, at rpm, target then, duty then:',*[r for y in Y if y[0]==t for r in y[2]])
