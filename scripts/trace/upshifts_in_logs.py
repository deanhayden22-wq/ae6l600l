#!/usr/bin/env python3
"""Item 490: full-pedal upshifts in the 20.19c/e raw logs: boost against target, wastegate duty, timing and knock before and after (logs not in the repo; path in L)."""
import csv,glob,statistics as st
L='/home/dean/personal/ae6l600l/logs/'; seen=set(); E=[]
for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
    R=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: R.append({k:float(r[k]) for k in('time','RPM','MPH','Accelerator','Throttle','MAP','Trgt_Boost','wgdc','Timing','FBKC','FLKC','tdi','Tdp','MAF','IPW','wbo2','ATM(psi)')})
        except Exception: pass
    i=30
    while i<len(R)-100:
        a,b=R[i-1],R[i]
        if a['Accelerator']>50 and b['Accelerator']<=50 and max(x['Trgt_Boost'] for x in R[i-10:i])>12 and a['RPM']>4000:
            j=next((k for k in range(i,min(i+40,len(R))) if R[k]['Accelerator']>50),None)
            if j and R[j]['MPH']>30:
                k=next((k for k in range(j,min(j+25,len(R))) if R[k]['RPM']<.88*a['RPM']),None); key=(a['time'],a['RPM'],a['MAP'])
                if k and key not in seen: seen.add(key); E.append((f,R,i,j))
                i=j
        i+=1
print('full-pedal upshifts',len(E))
if __name__=='__main__':
    for f,R,i,j in E:
        print(f.split('/')[-2],'rpm %.0f to %.0f, pedal up %.2f s'%(R[i-1]['RPM'],R[j]['RPM'],R[j]['time']-R[i]['time']),'| psi absolute before %.1f, lowest %.1f'%(R[i-1]['MAP'],min(x['MAP'] for x in R[i:j+8])))
        for d in(0,.2,.4,.6,.8,1.,1.3,1.6,2.):
            x=next((x for x in R[j:j+90] if x['time']-R[j]['time']>=d),None)
            if x and x['Accelerator']>50: print('    %.1f rpm %.0f abs %.1f target abs %.1f duty %.0f I %.1f P %.1f timing %.1f FBKC %.1f FLKC %.1f wb %.1f'%(d,x['RPM'],x['MAP'],x['Trgt_Boost']+x['ATM(psi)'],x['wgdc'],x['tdi'],x['Tdp'],x['Timing'],x['FBKC'],x['FLKC'],x['wbo2']))
    top=[max(x['MAP'] for x in R[j:j+60] if x['Accelerator']>50) for f,R,i,j in E]; over=[max(x['MAP']-x['Trgt_Boost']-x['ATM(psi)'] for x in R[j+10:j+60] if x['Accelerator']>50 and x['Trgt_Boost']>12) for f,R,i,j in E]
    print('highest absolute pressure in 2.4 s after the shift',top,'P0108 limit 36.48; most over the target',[round(x,1) for x in over])
    print('knock steps',sum(any(b['FBKC']<a['FBKC']-.5 for a,b in zip(R[j:j+60],R[j+1:j+61])) for f,R,i,j in E),'of',len(E))
