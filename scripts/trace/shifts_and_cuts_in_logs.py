#!/usr/bin/env python3
"""Row 333: every time the pedal goes to 0 in gear in the 20.19c / 20.19e raw logs: how long it stays there, when the injectors stop, whether a gear change follows, and FBKC in the 2.5 s after the pedal comes back.  Logs not in the repo."""
import csv,glob,os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
from full_pedal_by_gear_in_logs import gear
def read(f):
    o=[]; R=[]; seen=set()
    for r in csv.DictReader(open(f,errors='replace')):
        try: x=dict(zip(('t','rpm','mph','ped','ipw','fbkc'),[float(r[k]) for k in('time','RPM','MPH','Accelerator','IPW','FBKC')]))
        except Exception: continue
        if x['t'] in seen: continue
        seen.add(x['t']); R.append(x)
    i=1
    while i<len(R):
        if R[i]['ped']<=.5<R[i-1]['ped'] and R[i]['t']-R[i-1]['t']<.5 and R[i]['mph']>8:
            j=i
            while j<len(R)-1 and R[j]['ped']<=.5 and R[j+1]['t']-R[j]['t']<.5: j+=1
            g=next((gear(R[k]) for k in range(i-1,max(0,i-8),-1) if gear(R[k])),0); t0=R[i]['t']; cut=next((R[k]['t']-t0 for k in range(i,j+1) if R[k]['ipw']<.9),None)
            k=j; 
            while k<len(R)-1 and R[k]['t']<R[j]['t']+2.5: k+=1
            g2=next((gear(x) for x in reversed(R[j:k+1]) if gear(x)),0); b=R[i-1]['fbkc']; m=min(x['fbkc'] for x in R[j:k+1])
            o.append((g,g2,R[i-1]['rpm'],R[j]['t']-t0,cut,min(0.,m-min(0.,b)),'19e' if '20.19e' in f else '19c'))
            i=j
        i+=1
    return o
BAND=((1000,2250),(2250,3000),(3000,4500),(4500,7500))
if __name__=='__main__':
    with Pool(8) as p: A=[x for v in p.map(read,sorted(glob.glob('/home/dean/personal/ae6l600l/logs/*20.19[ce]*/**/log0*.csv',recursive=True)),1) for x in v]
    up=[x for x in A if x[0] and x[1]==x[0]+1 and x[3]<2]; real=[x for x in A if x[0] and x[1]==x[0]]
    q=lambda v,p:sorted(v)[min(len(v)-1,int(p*len(v)))]
    print(len(A),'times the pedal went to 0 in gear;',len(up),'upshifts (next gear up, pedal at 0 under 2 s),',len(real),'without a gear change')
    print('upshifts: from gear, rpm | n | pedal at 0, s: middle, 90 %, 95 % | injectors stopped in % of them, after s (middle)')
    for g in(1,2,3,4):
        for lo,hi in BAND:
            v=[x for x in up if x[0]==g and lo<=x[2]<hi]
            if len(v)>7: c=[x[4] for x in v if x[4] is not None]; print('  ',g,lo,hi,'|',len(v),'| %.2f %.2f %.2f | %d%%'%(st.median(x[3] for x in v),q([x[3] for x in v],.9),q([x[3] for x in v],.95),100*len(c)/len(v)),'%.2f'%st.median(c) if c else '')
    for n in('19c','19e'):
        for t,f in(('with a fuel stop',lambda x:x[4] is not None),('without',lambda x:x[4] is None)):
            v=[x for x in up if x[6]==n and f(x)]
            if v: print('  ',n,'upshifts',t,len(v),': FBKC step in the 2.5 s after: %d (%.1f %%), deepest %.1f'%(sum(x[5]<-.5 for x in v),100*sum(x[5]<-.5 for x in v)/len(v),min(x[5] for x in v)))
    for lo,hi in BAND: 
        v=[x for x in real if lo<=x[2]<hi]
        if v: print('   no gear change, from %d to %d rpm: %d, pedal at 0 for %.1f s (middle), total %d s; cut in %d %%'%(lo,hi,len(v),st.median(x[3] for x in v),sum(x[3] for x in v),100*sum(x[4] is not None for x in v)/len(v)))
