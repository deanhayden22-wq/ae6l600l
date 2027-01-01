#!/usr/bin/env python3
"""Row 352: 20.19c against 20.19e in the same boxes of rpm (200) and load (0.05), raw logs, warm: knock steps (FBKC or FLKC down by more than 0.2) a minute in the cells whose cam angle went up, and the open loop share in the cells whose mixture went up.
Each box counts with the lesser of its two times, so both tunes get the same mix.  Also by log folder, intake air, and how much of it is one single minute."""
import csv,glob,os,random,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H]
import tested_cells_in_logs as T
def read(f):
    o={k:defaultdict(lambda:[0.,0.,0.]) for k in('cam','ol')}; p=q0=None; ev=[]; h=[]
    for q in csv.DictReader(open(f,errors='replace')):
        try: r={k:float(q[k]) for k in T.KEY+('IAT','Throttle')}
        except Exception: continue
        dt=r['time']-p if p is not None else 0; p=r['time']
        if not 0<dt<.3 or r['RPM']<700 or r['ECT']<160: q0=r; h=[]; continue
        h=(h+[r])[-25:]
        l=r['MAF']*60/r['RPM']; kn=(r['FBKC']<q0['FBKC']-.2 and r['FBKC']<0) or (-3<r['FLKC']-q0['FLKC']<-.2 and r['FLKC']<0) if q0 else False
        b=(int(r['RPM']//200)*200,round(l//.05*.05,2)); q0=r; x=T.TAB[T.T[4][0]]
        if l>.5 and abs(T.look(x[0],l,r['RPM'])-T.look(x[1],l,r['RPM']))>=.5:
            c=o['cam'][b]; c[0]+=dt; c[2]+=dt*r['IAT']
            if kn and (not ev or r['time']-ev[-1][0]>2): c[1]+=1; ev.append((r['time'],round(r['RPM']),round(l,2),r['avcs'],round(r['Timing'],1),r['IAT'],round(max(y['Throttle'] for y in h)-min(y['Throttle'] for y in h)),round(max(y['RPM'] for y in h)-min(y['RPM'] for y in h))))
        x=T.TAB[T.T[5][0]]
        if abs(T.look(x[0],l,r['RPM'])-T.look(x[1],l,r['RPM']))>=.1: c=o['ol'][b]; c[0]+=dt; c[1]+=dt*(r['CL/OL']==10)
    return os.path.basename(os.path.dirname(f)),{k:dict(v) for k,v in o.items()},ev
if __name__=='__main__':
    with Pool(8) as p: Z=p.map(read,sorted(glob.glob(T.LOGS%'[ce]',recursive=True)),1)
    for k in('cam','ol'):
        B={t:defaultdict(lambda:[0.,0.,0.]) for t in'ce'}
        for d,o,_ in Z:
            for b,v in o[k].items():
                c=B['e' if '20.19e' in d else 'c'][b]
                for i in range(3): c[i]+=v[i]
        com={b:min(B['c'][b][0],B['e'][b][0]) for b in B['c'] if b in B['e'] and min(B['c'][b][0],B['e'][b][0])>5}; w=sum(com.values())
        R={t:sum(com[b]*B[t][b][1]/B[t][b][0] for b in com)/w for t in'ce'}
        if k=='cam': print('cam cells, all: '+', '.join('20.19%s %d events in %.0f min'%(t,sum(v[1] for v in B[t].values()),sum(v[0] for v in B[t].values())/60) for t in'ce')+' | same boxes (%d, %.0f min): 20.19c %.2f a minute, 20.19e %.2f; intake air %.0f and %.0f F'%(len(com),w/60,60*R['c'],60*R['e'],*(sum(com[b]*B[t][b][2]/B[t][b][0] for b in com)/w for t in'ce')))
        else: print('open-loop cells, same boxes (%d, %.0f min): open loop %.0f %% with 20.19c, %.0f %% with 20.19e'%(len(com),w/60,100*R['c'],100*R['e']))
        if k=='ol':
            L=sorted({b[1] for b in com}); print('   by load:',', '.join('%.2f: %.0f -> %.0f %%'%(l,*(100*sum(com[b]*B[t][b][1]/B[t][b][0] for b in com if b[1]==l)/sum(com[b] for b in com if b[1]==l) for t in'ce')) for l in L))
    print('cam cells by log: folder | minutes | events (time s, rpm, load, cam, timing, intake F, throttle and rpm change in the second before)')
    for d,o,ev in Z:
        m=sum(v[0] for v in o['cam'].values())/60
        if m>.5 or ev: print('  ',d,'| %.1f |'%m,len(ev),*ev[:9])
