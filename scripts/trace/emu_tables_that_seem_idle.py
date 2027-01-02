#!/usr/bin/env python3
"""Row 472: the tables that moved none of the watched outputs in rows 466 to 471.  Each is halved and raised by half (a number that is 0: set to 1), one at a time, and the WHOLE memory and all chip registers of the running program are compared with an untouched copy at ten moments.
Cells that also differ when only tables that are never read are changed (the sums over the ROM) are left out.  emu_tables_that_seem_idle.py SITUATION OUT.json : {table: {'cells': [addresses], 'stack': read but thrown away}}; tables without an entry changed nothing at all.
emu_tables_that_seem_idle.py show DIR : one line per table;  save DIR : disassembly/maps/table_effects_small.json, read by the page of item 662."""
import glob,json,os,signal,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,check_tune as CT,emu_what_each_table_moves as P,emu_what_tables_move_more as M,emu_tables_without_effect_again as A
STACK=0xBB00   # RAM from 0xFFFFBB00 up is the stack
SIT={**P.RUN,**{s:getattr(M,s) for s in M.SIT}}; CONTROL=('Throttle Tip-in Enrichment A','Primary Open Loop Fueling (Failsafe)','Idle Speed Target B')
def rest():
    m=set(); [m.update(v['moved']) for v in json.load(open(P.DATA)).values()]; dead=CT.dead()
    return {n:t for n,t in P.tables().items() if n not in m and t.address not in dead}
def snap(c): return bytes(c.e.c.ram),bytes(memoryview(c.e.c.hw))
def trial(c,fs,ms,step,base=None):
    """snapshots at ten moments (base None), or the set of addresses that differ from base"""
    r,q=os.pipe(); p=os.fork()
    if p==0:
        os.close(r); signal.alarm(30+ms//100)
        try:
            for f in fs: f(c)
            k=[0]; o=[]; t0=c.t
            def each(cc,t):
                while k[0]<10 and t-t0>=(k[0]+1)*(ms-20)/10:
                    s=snap(cc); i=k[0]; k[0]+=1
                    if base is None: o.append(s)
                    elif s!=base[i]: o.extend([a for a in range(len(s[0])) if s[0][a]!=base[i][0][a]]+[0xC000+a//4 for a in range(0,len(s[1]),4) if s[1][a:a+4]!=base[i][1][a:a+4]]) if s[0]!=base[i][0] or s[1]!=base[i][1] else None
            (step or (lambda c,ms,each:c.drive(ms,each)))(c,ms,each); b=b''.join(x+y for x,y in o) if base is None else json.dumps(sorted(set(o))).encode()
        except BaseException as e: b=json.dumps(repr(e)[:80]).encode()
        with os.fdopen(q,'wb') as h: h.write(b)
        os._exit(0)
    os.close(q)
    with os.fdopen(r,'rb') as h: b=h.read()
    os.waitpid(p,0)
    if base is None: n=len(b)//10; return [(b[i*n:i*n+0xC000],b[i*n+0xC000:(i+1)*n]) for i in range(10)]
    return json.loads(b) if b else 'died'
def changes(t):
    e=A.edits(t); o=[e[k] for k in('half','x1.5') if k in e]
    return o or [e[k] for k in('+10%','-10%') if k in e]
def run(s):
    T=P.tables(); R=rest(); out={}
    for n,c,go,ms in SIT[s]():
        base=trial(c,[],ms,go); noise=set()
        for x in CONTROL:
            for f in changes(T[x]): noise|=set(trial(c,[f],ms,go,base))
        J=[(t,f) for t in R for f in changes(R[t])]; kids=[]
        for w in range(10):
            r,q=os.pipe(); p=os.fork()
            if p==0:
                os.close(r)
                with os.fdopen(q,'w') as h:
                    for t,f in J[w::10]:
                        d=trial(c,[f],ms,go,base)
                        if d: h.write(json.dumps([t,d])+'\n')
                os._exit(0)
            os.close(q); kids.append((r,p))
        for r,p in kids:
            with os.fdopen(r) as h:
                for l in h:
                    t,d=json.loads(l); q=out.setdefault(t,{'cells':[],'stack':0})
                    if isinstance(d,str): q['stopped']=d; continue
                    d=set(d)-noise; z={a&~3 if a<0xC000 else a for a in d if a<STACK or a>=0xC000}; q['cells']=sorted(set(q['cells'])|z)[:60]; q['n']=max(q.get('n',0),len(z)); q['stack']|=int(any(STACK<=a<0xC000 for a in d))
            os.waitpid(p,0)
    return out
def show(d,save=False):
    """list, or (save) disassembly/maps/table_effects_small.json for the page of item 662"""
    K={}; N={}; J=json.load(open(os.path.join(H,'..','..','disassembly','maps','decoded_labels.json')))['records']
    for r in J:
        if r['address'].startswith('0xFFFF'): N.setdefault(int(r['address'],16)&0xFFFF,r['name'])
    G={os.path.basename(f)[:-5]:json.load(open(f)) for f in sorted(glob.glob(d+'/*.json'))}
    for n,t in rest().items():
        x=[(s,v[n]) for s,v in G.items() if n in v]; c=[(s,v) for s,v in x if v['cells'] or 'stopped' in v]
        if c and save:
            s,v=min(c,key=lambda z:z[1].get('n',999)); names=[a for a in v['cells'] if N.get(a)] or v['cells']; K[n]={'cells':', '.join('`[%04X]` %s'%(a,N.get(a,'')) for a in names[:3])+(' and %d more'%(v['n']-3) if v.get('n',0)>3 else ''),'in':[s for s,_ in c]}; continue
        if save: continue
        if c: s,v=min(c,key=lambda z:z[1].get('n',999)); print('%s | %s | acts in %s; %s: %d cells, %s'%(t.category,n,' '.join(s for s,_ in c),s,v.get('n',0),v.get('stopped') or ', '.join('[%04X] %s'%(a,N.get(a,'')) for a in v['cells'][:5])))
        else: print('%s | %s | %s'%(t.category,n,'read, result thrown away: '+' '.join(s for s,_ in x) if x else 'changed no memory cell (limit not reached, or not read)'))
    if save: json.dump(K,open(P.SMALL,'w'),indent=0,sort_keys=True); print(len(K),'tables act somewhere')
if __name__=='__main__':
    if sys.argv[1]=='show': show(sys.argv[2])
    elif sys.argv[1]=='save': show(sys.argv[2],True)
    else: json.dump(run(sys.argv[1]),open(sys.argv[2],'w'))
