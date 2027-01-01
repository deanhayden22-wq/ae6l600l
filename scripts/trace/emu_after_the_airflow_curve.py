#!/usr/bin/env python3
"""Row 361: the smoother airflow curve of item 527 in a copy of 20.19e: same engine speed and same sensor voltage, which load does the ECU use before and after, and what do timing, mixture command and the learned knock cell do there?
Whole program held at every 400 rpm and 15 voltages where the load is 0.7 to 3.6.  The last column says how long the 20.19c/e logs were within 200 rpm and 0.05 V of the point.  Needs the raw logs for that column only."""
import csv,glob,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_airflow_curve as AC,airflow_curve_in_logs as A
W=AC.W; VOLT=[v for v in AC.NEW if v>=2.5]; RPM=range(1600,6401,400); LOGS='/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv'
X,Y=A.curve(); OLD={v:Y[min(range(len(X)),key=lambda i:abs(X[i]-v))] for v in VOLT}
def hold(k):
    n,rpm,v=k; g=OLD[v]; c=W.Car(n,dict(rpm=float(rpm),speed=rpm/35.,pedal=3.6,map=min(1700.,150+g*60/rpm*600),maf=v)); c.drive(3500); T=[]; c.drive(500,lambda _,t:t%20 or T.append(c.f(0x7E90)))
    return k,c.f(0x63F8),sum(T)/len(T),14.7/c.f(0x7310),c.b(0x8298),c.f(0x9244),dict(c.e.bad)
def time(f):
    o={}; last=None
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,v=float(r['time']),float(r['RPM']),float(r['MAF(V)'])
        except Exception: continue
        if last is not None and 0<t-last<.5 and v>2.45:
            a=min(RPM,key=lambda q:abs(q-rpm)); b=min(VOLT,key=lambda q:abs(q-v))
            if abs(b-v)<.06 and abs(a-rpm)<=200: o[a,b]=o.get((a,b),0)+t-last
        last=t
    return o
def job(j): return j[0].__name__,j[0](j[1])
if __name__=='__main__':
    P=[(r,v) for r in RPM for v in VOLT if .7<=OLD[v]*60/r<=3.6]; L=glob.glob(LOGS,recursive=True)
    with Pool(11) as p: Z=p.map(job,[(hold,(n,*q)) for q in P for n in('20.19e','fitted')]+[(time,f) for f in L],2)
    R={z[0]:z[1:] for n,z in Z if n=='hold'}; S={}
    for n,z in Z:
        if n=='time':
            for k,t in z.items(): S[k]=S.get(k,0)+t
    print(len(P),'points.  rpm, volts | load before, after | timing before, change | mixture command before, change | knock cell before, after | seconds in the logs   (only points where load moves over 1 %)'); Q=[]
    for q in P:
        a,b=R['20.19e',*q],R['fitted',*q]; d=(b[0]/a[0]-1,b[1]-a[1],b[2]-a[2]); Q.append((q,a,b,d,S.get(q,0)))
        if abs(d[0])>.01: print('   %d %.2f | %.2f %.2f | %5.1f %+.1f | %.2f %+.2f | %s %s | %.0f'%(*q,a[0],b[0],a[1],d[1],a[2],d[2],a[3],b[3],S.get(q,0)))
    m=[x for x in Q if abs(x[3][0])>.01]; w=sum(x[4] for x in m) or 1
    for v in VOLT: z=[x[3][0]*100 for x in Q if x[0][1]==v]; print('   %.2f V (%.0f g/s): load %+.1f to %+.1f %%'%(v,OLD[v],min(z),max(z)))
    print('all moved points, weighted with the time in the logs: timing %+.2f deg, mixture command %+.3f AFR'%(sum(x[3][1]*x[4] for x in m)/w,sum(x[3][2]*x[4] for x in m)/w))
    big=sorted(m,key=lambda x:-abs(x[3][1]))[:6]; print('largest timing changes:',', '.join('%d rpm %.2f V load %.2f: %+.1f'%(*x[0],x[1][0],x[3][1]) for x in big)); rich=sorted(m,key=lambda x:-abs(x[3][2]))[:6]; print('largest command changes:',', '.join('%d rpm %.2f V load %.2f: %+.2f'%(*x[0],x[1][0],x[3][2]) for x in rich))
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('A0',not any(r[5] for r in R.values()),'every function ran')
    u=[x for x in Q if x[0][1] in(2.912,2.99,3.065)]; say('A1',all(abs(x[3][0])<.02 for x in u),'between the bumps the load stays within 2 %')
    top=max(abs(x[3][1]) for x in m); say('A2',top<1.6,'timing moves by %.1f degrees at most, at a held point'%top)
    hi=[x for x in m if x[1][0]>=2.]; say('A3',all(abs(x[3][1])<1.05 and abs(x[3][2])<.35 for x in hi),'from load 2.0 up: timing %+.1f to %+.1f, command %+.2f to %+.2f'%(min(x[3][1] for x in hi),max(x[3][1] for x in hi),min(x[3][2] for x in hi),max(x[3][2] for x in hi)))
    c=[x for x in m if x[1][3]!=x[2][3]]; say('A4',len(c)<.1*len(m) and sum(x[4] for x in c)<.1*w,'the knock cell changes at %d of %d moved points, %.0f of %.0f logged seconds: %s'%(len(c),len(m),sum(x[4] for x in c),w,', '.join('%d/%.2f'%x[0] for x in c[:14])))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
