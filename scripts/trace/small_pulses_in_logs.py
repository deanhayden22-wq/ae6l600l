#!/usr/bin/env python3
"""Row 349: how short are the fuel pulses in the 20.19c / 20.19e raw logs (not in the repo), and how short would they be with other injectors?
Pulse without dead time = load x mixture x trims x 4.916 ms (item 463), today's 550.7 cc/min.  Warm engine, rows with fuel only."""
import csv,glob,os,sys
from collections import defaultdict
from multiprocessing import Pool
K=('time','RPM','MAF','FFB','AFC','AFL','IPW','MPH','Accelerator','ECT','Throttle','AFR'); CC=(550.7,680.,1000.); LIM=(.6,.8,1.,1.2,1.5)
def state(r,cut):
    if r['IPW']<1.: return 'fuel cut'
    if r['RPM']<1100: return 'idle, standing' if r['MPH']<2 else 'idle, rolling'
    if r['Accelerator']<1: return 'coasting, 1 s and less before a cut' if cut else 'coasting, fuel on'
    return 'pedal, load under 0.3' if r['load']<.3 else 'pedal, load 0.3 and more'
def read(f):
    R=[]; o=defaultdict(lambda:defaultdict(float)); e=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: x={k:float(r[k]) for k in K}
        except Exception: continue
        if R and x['time']<=R[-1]['time']: continue
        x['load']=60*x['MAF']/max(300,x['RPM']); x['pw']=x['load']*14.7/max(7,x['FFB'])*(1+(x['AFC']+x['AFL'])/100)*4.916; R.append(x)
    nxt=1e9
    for i in range(len(R)-2,0,-1):
        r=R[i]; dt=r['time']-R[i-1]['time']
        if r['IPW']<1.: nxt=r['time']
        if not 0<dt<.3 or r['ECT']<170 or r['RPM']<500: continue
        s=state(r,nxt-r['time']<1)
        if s=='fuel cut': o[s]['t']+=dt; continue
        o[s]['t']+=dt; o[s][round(r['pw'],2)]+=dt
        if s=='idle, standing': e.append(r['IPW']-r['pw'])
    return {k:dict(v) for k,v in o.items()},(sum(e),len(e))
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(read,sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)),1)
    T=defaultdict(lambda:defaultdict(float))
    for z,_ in Z:
        for s,v in z.items():
            for k,t in v.items(): T[s][k]+=t
    print('check: logged injector time minus worked-out pulse at idle %.2f ms on average (dead time 0.81)'%(sum(e[0] for _,e in Z)/sum(e[1] for _,e in Z)))
    for cc in CC:
        print('%.0f cc/min: hours | pulse ms shortest 1 %%, 10 %%, middle | share of the time under %s ms'%(cc,' '.join(map(str,LIM))))
        for s in sorted(T):
            v=sorted((k*CC[0]/cc,t) for k,t in T[s].items() if k!='t'); n=sum(t for _,t in v)
            if not v: 
                if cc==CC[0]: print('   %-38s %.2f'%(s,T[s]['t']/3600))
                continue
            def q(a):
                c=0
                for k,t in v:
                    c+=t
                    if c>=a*n: return k
            print('   %-38s %.2f | %.2f %.2f %.2f | %s'%(s,n/3600,q(.01),q(.1),q(.5),' '.join('%.0f %%'%(100*sum(t for k,t in v if k<l)/n) for l in LIM)))
