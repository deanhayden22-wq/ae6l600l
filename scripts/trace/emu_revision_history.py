#!/usr/bin/env python3
"""Row 485: what each revision changed on the running engine, 20.8 to 20.19g.  Every file is run against the one before it with scripts/compare_on_engine.py: 132 steady points and seven situations, all edits together.
emu_revision_history.py run OUT.json [workers];   emu_revision_history.py page OUT.json : docs/what-each-revision-changed.md"""
import json,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[os.path.join(H,'..'),H]
import compare_on_engine as X
REV=['20.8 tiny wrex','20.9 tiny wrex','20.10 tiny wrex','20.11','20.12','20.13','20.14','20.15','20.16','20.17','20.17a','20.18','20.18a','20.19','20.19a','20.19b','20.19c','20.19d','20.19e','20.19f','20.19g']
SIT=('press','pull','lift','idle','start','cruise','hot'); UNIT={'load':'load','timing':'timing °','mixture factor':'mixture factor','pulse us':'injector µs','plate':'plate','torque request':'torque request','duty':'duty %','boost target mm':'boost target psi','cam target':'cam °','tip-in pulse':'tip-in µs'}
shown=lambda q,v:'%s %+.*f'%(UNIT.get(q,q),0 if 'us' in q or q=='tip-in pulse' else 1 if q not in('load','mixture factor') else 2,v/51.715 if q=='boost target mm' else v)
def work(k):
    kind,a,b,x=k
    try: return k,(X.steady((a,b,*x))[1] if kind=='p' else {n:r.get('ALL',{}) for n,r in X.one((x,a,b))[1]})
    except BaseException as e: return k,{'error':repr(e)[:90]}
if __name__=='__main__':
    P=list(zip(REV,REV[1:]))
    if sys.argv[1]=='run':
        J=[('p',a,b,g) for a,b in P for g in X.GRID]+[('s',a,b,s) for a,b in P for s in SIT]; part=sys.argv[2]+'.part'; o=[json.loads(l) for l in open(part)] if os.path.exists(part) else []; done={json.dumps(k) for k,_ in o}; J=[j for j in J if json.dumps(j) not in done]; h=open(part,'a')
        with Pool(int(sys.argv[3]) if len(sys.argv)>3 else 8,maxtasksperchild=40) as p:
            for k,r in p.imap_unordered(work,J,1): o.append((k,r)); h.write(json.dumps((k,r))+'\n'); h.flush()
        json.dump(o,open(sys.argv[2],'w')); print(len(o),'runs,',sum('error' in r for _,r in o),'errors')
    else:
        D=json.load(open(sys.argv[2])); ok=lambda v:isinstance(v,(int,float)); L=['# What each revision changed on the running engine','','Made by `scripts/trace/emu_revision_history.py` (item %s). Each file was run against the one before it in the emulated program: 132 steady points (1600 to 6200 rpm, load 0.3 to 2.6, warm) and seven situations.'%(sys.argv[3] if len(sys.argv)>3 else '?'),'Both files get the same sensor volts, so an edit of the airflow curve shows as load. It shows what the ECU asks for. It does not show knock, power or real boost. Small changes that stay under the limits of `change_and_compare.py` are left out.','**Full pull:** up to 20.19d the simple turbo model runs over the 22 psi target, pressure code P0108 comes and duty drops to 0 (20.19e does not get there). Large duty, load and injector changes in the column "pull" come from that, not from one table.','','| Step | Changed tables | Steady points that move | Largest changes at steady points | Situations that move |','|---|---|---|---|---|']
        for a,b in P:
            bl=X.blocks(X.rom(a),X.rom(b)); pts=[(tuple(k[3]),r) for k,r in D if k[0]=='p' and k[1]==a and k[2]==b]; er=sum('error' in r for _,r in pts); m=[(g,r) for g,r in pts if r and 'error' not in r]; big={}
            for g,r in m:
                for q,v in r.items():
                    if ok(v) and abs(v)>abs(big.get(q,(0,))[0]): big[q]=(v,g)
            sit=[]
            for k,r in D:
                if k[0]=='s' and k[1]==a and k[2]==b:
                    for n,d in r.items():
                        if n!='error' and d: sit.append(n+': '+', '.join(shown(q,v) for q,v in d.items() if ok(v)))
            names=sorted({t.replace(' (axis)','') for t in bl}); L.append('| %s → **%s** | %d: %s | %d of %d%s | %s | %s |'%(a.split()[0],b.split()[0],len(names),'; '.join(names),len(m),len(pts)-er,' (%d failed)'%er if er else '','; '.join('%s at %d/%.1f'%(shown(q,v),*g) for q,(v,g) in big.items()) or 'none','; '.join(sit) or 'none'))
        open(os.path.join(H,'..','..','docs','what-each-revision-changed.md'),'w').write('\n'.join(L)+'\n'); print('\n'.join(L))
