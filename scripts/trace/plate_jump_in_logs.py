#!/usr/bin/env python3
"""The throttle plate map steps from about 54 to 102 between torque ratio 0.99 and 1.0 (item 676).  How often does the car go over that step, at what pedal, and does it go back and forth?
Raw logs of 20.19c, e, f (not in the repo), warm engine.  Ratio = logged RQTQ over "Requested Torque Base (RPM)".  One crossing = ratio from under 0.97 to 0.995 or more; "back and forth" = back under 0.97 within a second."""
import csv,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
K=('time','RPM','MAP','Accelerator','RQTQ','Throttle','ECT')
def one(f):
    import re
    v='20.19'+re.search(r'20\.19([cef])',f)[1]; bx=C.A(C.BASE,v)[0]; bz=C.DF.get(C.BASE).read(C.ROM[v]); bz=bz[0] if isinstance(bz[0],list) else bz; R=[]
    with open(f,errors='replace') as h:
        rd=csv.reader(h); hd=next(rd); nm=lambda k:next((i for i,x in enumerate(hd) if x==k or (k=='Throttle' and x.lower().startswith('throttle'))),None); ix=[nm(k) for k in K]
        if None in ix: return f,v,None,0.,0.
        for r in rd:
            try: t,rpm,mp,ped,rq,thr,ect=[float(r[i]) for i in ix]
            except (ValueError,IndexError): continue
            if ect>=160 and rpm>700: i,w=C.pos(bx,rpm); R.append((t,rpm,mp,ped,rq/(bz[i]*(1-w)+bz[i+1]*w),thr))
    T=sum(min(.3,max(0,b[0]-a[0])) for a,b in zip(R,R[1:])); full=sum(min(.3,max(0,b[0]-a[0])) for a,b in zip(R,R[1:]) if a[4]>=.995); ev=[]; low=None
    for i,x in enumerate(R):
        if x[4]<.97: low=i
        elif x[4]>=.995 and low is not None:
            if x[0]-R[low][0]<1.:
                a=R[low]; j=i
                while j<len(R)-1 and R[j][0]<x[0]+1.: j+=1
                k=next((q for q in range(i,j) if R[q][4]<.97),None); blip=any(q[3]<2 and q[0]<x[0]+.7 for q in R[i:j+1]); ev.append((a[1],a[3],x[3],a[5],max(q[5] for q in R[i:j+1]),x[2],max(q[2] for q in R[i:j+1]),k is not None,round(x[0]-a[0],2),blip,(max(q[3] for q in R[i:k+1])-R[k][3]) if k is not None else 0.))
            low=None
    return f,v,ev,T,full
if __name__=='__main__':
    with Pool(9) as p: O=p.map(one,C.files(),1)
    O=[o for o in O if o[2] is not None]; E=[e for o in O for e in o[2]]; T=sum(o[3] for o in O); print('%d logs, %.1f h warm; %.0f s at or over ratio 0.995; %d crossings, %.1f an hour; %d went back under 0.97 within a second'%(len(O),T/3600,sum(o[4] for o in O),len(E),len(E)/T*3600,sum(e[7] for e in E)))
    med=lambda v:sorted(v)[len(v)//2] if v else float('nan'); print('rpm band | crossings | pedal at the crossing: lowest, middle, highest | plate before, highest within 1 s (middle) | psi absolute before, highest within 1 s (middle) | back and forth')
    for a,b in((700,1600),(1600,2400),(2400,3000),(3000,3600),(3600,4400),(4400,7000)):
        q=[e for e in E if a<=e[0]<b]
        if q: print('%4d-%4d | %3d | %.0f %.0f %.0f | %.0f %.0f | %.1f %.1f | %d'%(a,b,len(q),min(e[2] for e in q),med([e[2] for e in q]),max(e[2] for e in q),med([e[3] for e in q]),med([e[4] for e in q]),med([e[5] for e in q]),med([e[6] for e in q]),sum(e[7] for e in q)))
    print('crossings under 70 %% pedal: %d; under 60 %%: %d'%(sum(e[2]<70 for e in E),sum(e[2]<60 for e in E)))
    B=[e for e in E if e[9]]; N=[e for e in E if not e[9]]; print('throttle blips (pedal back to 0 within 0.7 s, as in a downshift): %d; the other %d:'%(len(B),len(N)))
    for e in sorted(N): print('   %4.0f rpm, pedal %.0f -> %.0f %%, plate %.0f -> %.0f, psi %.1f -> %.1f%s'%(*e[:7],', back under 0.97 within a second' if e[7] else ''))
    K=[e for e in E if e[7] and e[10]<3]; print('fell back under 0.97 although the pedal had not come up by 3 points: %d of %d'%(len(K),sum(e[7] for e in E)))
    for e in K: print('    %4.0f rpm, pedal %.0f %%, highest plate %.0f'%(e[0],e[2],e[4]))
