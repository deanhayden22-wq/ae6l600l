#!/usr/bin/env python3
"""Row 437: total timing in the zone where 20.19g adds some (4000 to 5200 rpm, load 1.44 to 1.9), by intake air, 20.19f against 20.19g and stock; and the most timing logged there in the raw logs of 20.18a to 20.19f.  Nothing in rom/ is changed."""
import csv,os,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,files_19g,added_timing_zone_in_logs as Z
W=F.W; files_19g.put(W.M.ROMS); N=('stock','20.19f','20.19g'); A_=(10,30,50,80,110); P_=[(r,l) for r in(4000,4400,4800,5200) for l in(1.5,1.7,1.9)]
def row(k):
    n,a=k; st=lambda r,l:dict(rpm=float(r),speed=r/42.,pedal=2.6,map=400+l*500,maf=F.volts(n,l*r/60)); c=W.Car(n,st(*P_[0]),force={0x6354:90.,0x6350:88.,0x6364:(a-32)/1.8,0x971C:0,0x9704:0}); c.drive(3000); o=[]
    for q in P_: c.state(st(*q)); c.drive(1800); o.append((c.f(0x7E90),c.f(0x63F8)))
    return k,o,dict(c.e.bad)
def log(f):
    o=defaultdict(list)
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd)
        try: ix=[hd.index(k) for k in('RPM','load','Timing','IAT','ECT','Accelerator','FBKC')]
        except ValueError: return o
        for r in rd:
            try: x=[float(r[i]) for i in ix]
            except (ValueError,IndexError): continue
            if x[4]>160 and x[5]>3 and 3900<=x[0]<5300 and 1.4<=x[1]<2.0: o[int(x[0]/400+.5)*400,min(1.9,max(1.5,round(round((x[1]-1.5)/.2)*.2+1.5,1))),min(3,max(0,int(x[3]-30)//20))].append((x[2],x[6]))
    return o
def job(j): return j[0],(row if j[0]=='e' else log)(j[1])
if __name__=='__main__':
    with Pool(9) as p: Q=p.map(job,[('e',(n,a)) for n in N for a in A_]+[('l',f) for f in Z.files()],1)
    R={z[0]:z[1:] for t,z in Q if t=='e'}; L=defaultdict(list)
    for t,z in Q:
        if t=='l': [L[k].extend(v) for k,v in z.items()]
    print('timing in the program | rpm, load',*['%d/%.1f'%q for q in P_]); [print('   %-7s %3d F |'%(n,a),' '.join('%8.1f'%x[0] for x in R[n,a][0])) for a in A_ for n in N]
    print('logged timing, rows | middle, most | rows with FBKC below 0, by intake air')
    for q in P_:
        c=[]
        for b in range(4):
            v=sorted(L.get((*q,b),[])); c.append('%s: '%('under 50 F','50 to 70','70 to 90','over 90')[b]+('%d rows, %.1f, %.1f | %d'%(len(v),v[len(v)//2][0],v[-1][0],sum(x[1]<-.2 for x in v)) if v else 'none'))
        print('   %d/%.1f'%q,'; '.join(c))
    ok=[]; e=lambda n,a,i:R[n,a][0][i][0]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    d=[e('20.19g',a,i)-e('20.19f',a,i) for a in A_ for i in range(len(P_))]; c=[e('20.19f',30,i)-e('20.19f',80,i) for i in range(len(P_))]; say('C0',not any(r[1] for r in R.values()),'every function ran')
    say('C1',-.3<min(d) and max(d)<1.3,'20.19g adds %.2f to %.2f at any air temperature'%(min(d),max(d))); print('   30 F against 80 F adds %.1f to %.1f in 20.19f; most of all at 20.19g: %.1f'%(min(c),max(c),max(e('20.19g',a,i) for a in A_ for i in range(len(P_))))); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
