#!/usr/bin/env python3
"""Row 334: steady open loop in the raw logs (not in the repo), split in two: what the program did over its command (injector time against airflow) and what the wideband shows over what the program did.
Steady: command (FFB) under 13.9 and within 0.15, airflow within 6 % and rpm within 4 % for 1.2 s; the wideband is read 0.32 s later.  Dead time from 'Injector Latency_' at 14 V (0.806 ms)."""
import csv,glob,os,statistics as st,sys
from collections import deque
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from emu_injector_time_per_cylinder import table
DEAD=.806; KEY=('time','wbo2','FFB','AFC','AFL','RPM','IAT','MAF','IPW','ECT','MAP','ATM(psi)','FBKC')
def read(f):
    o=[]; w=deque(); last=-9
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=dict(zip(KEY,[float(r[k]) for k in KEY]))
        except Exception: continue
        if w and not 0<x['time']-w[-1]['time']<.3: w.clear()
        w.append(x)
        while x['time']-w[0]['time']>1.52: w.popleft()
        if x['time']-w[0]['time']<1.44 or x['time']-last<.4: continue
        v=[y for y in w if y['time']<=x['time']-.32]; m=lambda k:st.mean(y[k] for y in v); sp=lambda k:max(y[k] for y in v)-min(y[k] for y in v)
        if not(9<m('FFB')<13.9 and sp('FFB')<.15 and sp('MAF')<.06*m('MAF') and sp('RPM')<.04*m('RPM') and m('ECT')>165 and m('MAF')>8 and max(abs(y['AFC']) for y in v)<.01): continue
        last=x['time']; load=60*m('MAF')/m('RPM'); t=m('IPW')-DEAD
        if min(y['IPW'] for y in w)<1.5: continue                                   # fuel cut
        base=t/(1+table('A',t,m('RPM'))/100); phi=base/(4.916*load); wb=st.mean(y['wbo2'] for y in w if y['time']>=x['time']-.5)
        if 9.5<wb<15.5: o.append((m('FFB'),phi,wb,m('AFL'),m('IAT'),m('RPM'),load,m('MAF'),f.split('/')[-2]))
    return o
if __name__=='__main__':
    F=[f for n in('20.19[ce]',) for f in sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*%s*/**/log0*.csv'%n,recursive=True))]
    with Pool(8) as p: A=sorted({x for v in p.map(read,F,1) for x in v})
    f=lambda v,k: '%+.1f (%+.1f %+.1f)'%(st.median(k(x) for x in v),*[sorted(k(x) for x in v)[int(q*len(v))] for q in(.1,.9)])
    prog=lambda x:100*(x[1]/(14.7/x[0])-1); out=lambda x:100*(14.7/x[2]/x[1]-1); both=lambda x:100*(x[0]/x[2]-1); net=lambda x:prog(x)-x[3]
    print(len(A),'steady open loop points.  %, rich is +: middle (10 %, 90 %)')
    print('group | n | AFL | fuel given over the command | the same without AFL | wideband over the command | wideband over the fuel given | AFR wideband - command')
    def line(n,v):
        if len(v)>9: print('  ',n,'|',len(v),'| %+.1f |'%st.median(x[3] for x in v),f(v,prog),'|',f(v,net),'|',f(v,both),'|',f(v,out),'| %+.2f'%st.median(x[2]-x[0] for x in v))
    line('all',A)
    for d in sorted({x[8] for x in A}): line(d,[x for x in A if x[8]==d])
    for lo,hi in((40,60),(60,75),(75,90),(90,120)): line('intake air %d to %d F'%(lo,hi),[x for x in A if lo<=x[4]<hi])
    for lo,hi in((.5,.9),(.9,1.2),(1.2,1.6),(1.6,2.2),(2.2,3.5)): line('load %.1f to %.1f'%(lo,hi),[x for x in A if lo<=x[6]<hi])
    for lo,hi in((8,23),(23,40),(40,70),(70,120),(120,400)): line('airflow %d to %d g/s'%(lo,hi),[x for x in A if lo<=x[7]<hi])
    print('wideband over the command, % (n), by load and intake air'); T=((40,60),(60,75),(75,90),(90,120))
    print('   load      '+''.join('%16s'%('%d to %d F'%t) for t in T))
    for lo,hi in((.5,.9),(.9,1.05),(1.05,1.2),(1.2,1.6),(1.6,2.2)):
        o=''
        for a,b in T:
            v=[both(x) for x in A if lo<=x[6]<hi and a<=x[4]<b]; o+='%16s'%('%+.1f (%d)'%(st.median(v),len(v)) if len(v)>9 else '-')
        print('   %.2f to %.2f'%(lo,hi),o)
    print('the same by rpm, load 0.9 to 1.2: rpm | n | fuel over the command | wideband over the command')
    for lo in range(2400,4200,300):
        v=[x for x in A if .9<=x[6]<1.2 and lo<=x[5]<lo+300]
        if len(v)>9: print('  ',lo,'|',len(v),'| %+.1f | %+.1f'%(st.median(map(prog,v)),st.median(map(both,v))))
    print('by day, same load: wideband over the command, % (n): load 0.9 to 1.2, load 1.2 to 1.6')
    for d in sorted({x[8] for x in A}):
        v=[[both(x) for x in A if x[8]==d and lo<=x[6]<hi] for lo,hi in((.9,1.2),(1.2,1.6))]
        if max(map(len,v))>9: print('  ',d,*['| %+.1f (%d)'%(st.median(q),len(q)) if len(q)>9 else '| -' for q in v])
