#!/usr/bin/env python3
"""Row 423: item 602 found 6.1 to 7.6 % more injector time from 6 % more airflow.  Which term of the pulse formula (item 115) adds the rest?
20.19e, steady, warm, true airflow 8.3 to 20 g/s, signal right or 6 % high; every term read out of RAM, and the per-injector compensation worked out again from its table.  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,defs
W=F.W; PT=[(g,r) for g in(8.3,9.,10.,14.,20.) for r in(1500,2000,2500)]
C=dict(load=0x63F8,ffb=0x7310,afc=0x76D4,afl=0x7878,small=0x7BC4,base=0x7324,rpm=0x6624)
T=[t for t in defs.load().tables if t.name.startswith('Per Injector Pulse Width Compensation')]; T.sort(key=lambda t:t.name)
def look(t,r,x,y):
    X,Y,Z=t.x_axis.read(r),t.y_axis.read(r),t.read(r); k=lambda A,v:(lambda i:(i,max(0.,min(1.,(v-A[i])/(A[i+1]-A[i])))))(max([0]+[i for i in range(len(A)-1) if A[i]<=v])); i,u=k(X,x); j,w=k(Y,y)
    return 1+((Z[j][i]*(1-u)+Z[j][i+1]*u)*(1-w)+(Z[j+1][i]*(1-u)+Z[j+1][i+1]*u)*w)/100
def pt(k):
    g,r,x=k; c=W.Car('20.19e',dict(rpm=float(r),speed=r/35.,pedal=1.6,map=250.+300*60*g/r,maf=F.volts('20.19e',g*x)),force={0x6354:0.,0x6350:88.,0x6364:20.,0x971C:0,0x9704:0}); c.drive(9000)
    return k,{q:c.f(a) for q,a in C.items()},[c.f(0x7328+4*i) for i in range(4)],dict(c.e.bad)
if __name__=='__main__':
    with Pool(10) as p: R={z[0]:z[1:] for z in p.map(pt,[(g,r,x) for g,r in PT for x in(1.,1.06)],1)}
    rom=F.E; stock=open(os.path.join(H,'..','..','rom','ae5l600l.bin'),'rb').read(); ch=lambda a,b:100*(b/a-1); D=[]; off=0.
    print('true g/s, rpm | base pulse ms | change % of: load, mixture, AFC, small-pulse factor, base pulse | injector time, cylinders 1 to 4 | of that from the compensation table')
    for g,r in PT:
        (a,A,_),(b,B,_)=R[g,r,1.],R[g,r,1.06]; f=[[look(t,rom,s['base']/1000,s['rpm']) for t in T] for s in(a,b)]
        for s,P,m in((a,A,f[0]),(b,B,f[1])): off=max(off,*[abs(P[i]/s['base']/m[i]-1)*100 for i in range(4)])
        d=dict(base=ch(a['base'],b['base']),inj=[ch(A[i],B[i]) for i in range(4)],comp=[ch(f[0][i],f[1][i]) for i in range(4)],rest=max(abs(ch(a[q],b[q])) for q in('ffb','afc','small')) ); D.append(d)
        print('   %4.1f %d | %.2f | %+.2f %+.2f %+.2f %+.2f %+.2f | %s | %s'%(g,r,a['base']/1000,ch(a['load'],b['load']),ch(a['ffb'],b['ffb']),ch(a['afc'],b['afc']),ch(a['small'],b['small']),d['base'],' '.join('%+.1f'%v for v in d['inj']),' '.join('%+.2f'%v for v in d['comp'])))
    print('the table at 2000 rpm, %: pulse ms',*['%.1f'%x for x in T[0].x_axis.read(rom)[:8]]); [print('   cylinder',i+1,*['%+.1f'%v for v in t.read(rom)[list(t.y_axis.read(rom)).index(2000.)][:8]]) for i,t in enumerate(T)]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('P0',not any(v[-1] for v in R.values()),'every function ran'); say('P1',all(d['rest']<.05 and 5.9<d['base']<6.1 for d in D),'the base pulse goes up by 6 %; mixture, AFC and small-pulse factor stay within 0.05 % (first tried with 0.01; the mixture map itself moves by 0.03 at 14 and 20 g/s)')
    say('P2',off<.15,'injector time = base pulse x "Per Injector Pulse Width Compensation" at every point, within %.3f %%'%off); say('P3',all(abs((1+d['base']/100)*(1+d['comp'][i]/100)*100-100-d['inj'][i])<.15 for d in D for i in range(4)),'so that table is the whole of the rest: %+.1f to %+.1f %%'%(min(min(d['comp']) for d in D),max(max(d['comp']) for d in D)))
    say('P4',all(t.read(stock)==t.read(rom) and t.x_axis.read(stock)==t.x_axis.read(rom) for t in T),'the four tables are stock'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
