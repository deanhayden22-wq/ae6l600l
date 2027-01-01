#!/usr/bin/env python3
"""Row 332: boost at which the injectors are open all the time, two ways.  A (main): injector time per psi of absolute pressure straight from the logs, cylinder 1 as logged, cylinders 2 to 4 by the tables of item 514.  B: load per psi of absolute pressure by rpm from the 20.19c / 20.19e raw logs (boost over 9 psi, from 4600 rpm), and the boost at which the widest of cylinders 2 to 4 is 100 % open, from the loads of emu_injector_time_per_cylinder.py (item 514).
Load here is logged airflow / rpm.  Air temperature: load is scaled to 290 K over the logged intake air, a rule of thumb.  Logs not in the repo."""
import csv,glob,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M
from emu_injector_time_per_cylinder import ask,LOAD,table
DEAD=.8
RPM=(5200,5600,6000,6400); ATM=14.4
def read(f):
    o=[]; seen=set()
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,maf,mp,atm,iat,ped,ipw=[float(r[k]) for k in('time','RPM','MAF','MAP','ATM(psi)','IAT','Accelerator','IPW')]
        except Exception: continue
        if rpm<4600 or mp-atm<9 or (t,rpm,maf) in seen: continue
        seen.add((t,rpm,maf)); o.append((rpm,60*maf/rpm,mp,iat,mp-atm,ipw*rpm/1200,f.split('/')[-2],ipw))
    return o
def full(rpm):
    """load at which the widest cylinder is 100 % open, and cylinder 1"""
    _,G,_=ask(rpm); P={l:[100*(w+x[3])/(1.2e8/rpm) for w in x[2]] for l,x in G.items()}
    def at(i,lim=100): return next((G[a][0]+(G[b][0]-G[a][0])*(lim-P[a][i])/(P[b][i]-P[a][i]) for a,b in zip(LOAD,LOAD[1:]) if P[a][i]<lim<=P[b][i]),None)
    v=[at(i) for i in range(4)]; w=[at(i,95) for i in range(4)]; return rpm,min([x for x in v[1:] if x] or [9]),v[0] or 9,min([x for x in w[1:] if x] or [9])
def target(rpm,n):
    t=defs.load().get('Target Boost_'); r=M.ROMS[n]; Y=t.y_axis.read(r); V=t.read(r); i=max(i for i in range(len(Y)) if Y[i]<=rpm); j=min(i+1,len(Y)-1); a=(rpm-Y[i])/(Y[j]-Y[i]) if j>i else 0; return max(V[i])*(1-a)+max(V[j])*a
if __name__=='__main__':
    L=sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True))
    with Pool(8) as p: F=p.map_async(full,RPM,1); A=[x for v in p.map(read,L,1) for x in v]; F=dict((r,x) for r,*x in F.get())
    WB={}; WA={}
    print(len(A),'rows from',len({x[6] for x in A}),'folders, intake air %.0f to %.0f F'%(min(x[3] for x in A),max(x[3] for x in A)))
    print('rpm | rows, load per psi absolute at 62 F: middle, lowest, highest | load at 95 % and 100 % of cylinders 2-4, 100 % of cylinder 1 | boost psi at 100 % (95 %) with intake air at 50, 80, 110 F | target 20.19c, 20.19e')
    for r in RPM:
        v=sorted(x[1]/x[2]*((x[3]-32)/1.8+273)/290 for x in A if abs(x[0]-r)<200)
        if not v: print('  ',r,'no rows'); continue
        m=st.median(v); w,one,w95=F[r]; b=lambda l,f:l/(m*290/((f-32)/1.8+273))-ATM; WB[r]=b(w,80)
        print('  ',r,'| %d, %.4f %.4f %.4f'%(len(v),m,v[0],v[-1]),'| %.2f %.2f %.2f'%(w95,w,one),'|',*['%.1f (%.1f)'%(b(w,f),b(w95,f)) for f in(50,80,110)],'| %.1f %.1f'%(target(r,'20.19c'),target(r,'20.19e')))
    print('A: from logged injector time, boost over 12 psi: rpm | rows, % open per psi absolute at 62 F without dead time, middle (lowest, highest) | widest cylinder over cylinder 1 | boost psi at 100 % of the widest cylinder at 50, 80, 110 F; cylinder 1 at 80 F | check: open % worked out back for the logged rows, middle error')
    for r in RPM:
        q=[x for x in A if abs(x[0]-r)<200 and x[4]>12]
        if len(q)<4: print('  ',r,len(q),'rows'); continue
        h=lambda x:((x[3]-32)/1.8+273)/290; g=[(x[7]-DEAD)*x[0]/1200/x[2]*h(x) for x in q]; m=st.median(g); z=[(x[7]-DEAD)/(1+table('A',x[7]-DEAD,x[0])/100) for x in q]
        wide=st.median(max(1+table(c,y,x[0])/100 for c in 'BCD')/(1+table('A',y,x[0])/100) for x,y in zip(q,z)); room=100-DEAD*r/1200
        b=lambda k,f:room/(m*k*290/((f-32)/1.8+273))-ATM; WA[r]=b(wide,80); err=st.median(abs(m*x[2]/h(x)+DEAD*x[0]/1200-x[5]) for x in q)
        print('  ',r,'| %d, %.3f (%.3f %.3f) | %.3f |'%(len(q),m,min(g),max(g),wide),*['%.1f'%b(wide,f) for f in(50,80,110)],'; %.1f | %.1f'%(b(1,80),err))
    print('   (B is the table above)')
    for x in sorted(A,key=lambda x:-x[5])[:6]: print('   widest logged: %.0f rpm load %.2f at %.1f psi, %.0f F: cylinder 1 %.0f %% open (%s)'%(x[0],x[1],x[4],x[3],x[5],x[6]))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('I1',len(WA)==len(WB)==len(RPM) and max(abs(WA[r]-WB[r]) for r in RPM)<2,'both ways agree within %.1f psi'%max(abs(WA[r]-WB[r]) for r in RPM))
    say('I2',all(a>b for a,b in zip([WA[r] for r in RPM],[WA[r] for r in RPM][1:])),'the boost the injectors can feed falls with rpm: %s at 80 F'%({r:round(v,1) for r,v in WA.items()},))
    say('I3',WA[5200]>target(5200,'20.19c') and WA[6000]<target(6000,'20.19e') and WA[5600]>target(5600,'20.19e')>WA[5600]-2,'20.19e asks for more than that at 6000 rpm, 20.19c from 5600 rpm up')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
