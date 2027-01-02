#!/usr/bin/env python3
"""Row 1720: every on/off limit that goes through the helper 0x0BE800, run one by one (left open by item 1600).
Each of its callers is run in the emulator with every call of the helper watched.  For each call: which cell or argument is compared, which calibration number moves the upper limit, which the lower one (or the gap).
Then the value is swept up and down in 1/10 steps of the gap, with the flag kept in RAM from pass to pass: where does it switch on, where off?
  as it is | the lower number raised over the upper one | the upper number lowered under the lower one
limit_pairs_helper.py [workers]"""
import collections,json,time,os,random,struct,sys
from multiprocessing import get_context
H=os.path.dirname(os.path.abspath(__file__)); RT=os.path.join(H,'..','..'); sys.path[:0]=[H,os.path.join(RT,'scripts'),os.path.join(RT,'scripts','mapping')]
import table_probe as TP, sh2e_emu as EM, emu_requested_torque as T, defs
F=EM.f2b; G=T.b2f; HELP=0x0BE800; A=0xFFFF0000
ROMS={'20.19c':T.REAL,'stock':T.STOCK,'20.19e':T.REV_E,'20.19g':open(os.path.join(RT,'rom/AE5L600L 20g rev 20.19g.bin'),'rb').read()}
f32=lambda r,a:struct.unpack('>f',r[a:a+4])[0]
def callers(): return [(int(f['entry'],16),int(f['end'],16)) for f in json.load(open(os.path.join(RT,'disassembly/maps/function_census.json')))['functions'] if '0x0BE800' in f['callees']]
class Run:
    """one routine, one RAM; set() fixes the compared value"""
    def __init__(s,img,fn,seed):
        s.fn=fn; e=s.e=TP.P(img); e.init[:]=b'\x01'*len(e.init); e.out={}; e.setup(seed,fn); r=random.Random(seed)
        s.r=[r.choice((0,0,1,1,2,3)) for _ in range(4)]; s.f=[F(r.choice((r.uniform(0,3),r.uniform(20,120),r.uniform(500,7000)))) for _ in range(4)]; s.fix=None
    def go(s):
        """{return address: (value, upper, gap, answer, old flag)}, or None"""
        e=s.e
        for a,v in list(e.out.items()):                 # float results of the last pass (a lagged speed, say) are put back, so a limit made from one stands still; the flag bytes stay
            if v[0]==4: [e.own.pop(a+i,None) for i in range(4)]
        e.R[4:8]=s.r; e.FR[4:8]=s.f; e.R[8:15]=[0]*7; e.R[15],e.pr,e.pc=EM.STACK_TOP,EM.RETURN_MAGIC,s.fn; n=0; got={}; at=None
        if s.fix:
            q,v=s.fix
            if q<8: e.FR[q]=F(v)
            else: e.write(A|q,4,F(v))
        try:
            while e.pc!=EM.RETURN_MAGIC:
                n+=1
                if n>6000: return None
                if e.pc in TP.OKCHK or e.pc in TP.STUB0: e.R[0]=0; e.pc=e.pr; continue
                if e.pc==HELP: at=e.pr; x=(G(e.FR[4]),G(e.FR[5]),G(e.FR[6])); old=e.R[4]
                elif at is not None and e.pc==at: got[at]=(*x,e.R[0],old); at=None
                e.step()
        except (EM.EmuError,ZeroDivisionError,OverflowError,ValueError): return None
        return got
def put(img,a,v): b=bytearray(img); b[a:a+4]=struct.pack('>f',v); return bytes(b)
def source(img,fn,seed,site,x):
    """argument number (4..7) or cell that holds the value"""
    for q in range(4,8):
        r=Run(img,fn,seed); r.fix=(q,x*1.37+1); g=r.go()
        if g and site in g and abs(g[site][0]-(x*1.37+1))<1e-3*abs(x*1.37+1): return q
    r=Run(img,fn,seed); r.go()
    for c in sorted({a&0xFFFF for a in r.e.reads}):
        r=Run(img,fn,seed); r.fix=(c,x*1.37+1); g=r.go()
        if g and site in g and abs(g[site][0]-(x*1.37+1))<1e-3*abs(x*1.37+1): return c
def sweep(img,fn,seed,site,src,up,gap):
    """(on at, off at) for a slow rise and fall; None = never; sets of answers with the value held still are checked too"""
    g=abs(gap) or abs(up)*.1 or 1.; lo,hi=-2.05*g,1.95*g; r=Run(img,fn,seed); on=off=None; last=None; flut=0
    def over(x):                                        # value minus upper limit, as the helper gets them: one limit is made from a lag of the value itself
        q=Run(img,fn,seed); q.fix=(src,x); z=q.go(); return z[site][0]-z[site][1] if z and site in z else None
    a,b=over(up),over(up+g)
    if a is None or b is None or b-a<.05*g: return None
    k=g/(b-a); x0=up-a*k; at=lambda d:x0+d*k
    X=[lo]*3+[lo+(hi-lo)*i/40 for i in range(41)]; D=[hi]*2+X[::-1]
    for part,S in((0,X),(1,D)):
        for x in S:
            r.fix=(src,at(x)); z=r.go()
            if not z or site not in z: return None
            a=z[site][3]&255
            if abs(x)<g/2 or abs(x+g)<g/2: z2=r.go(); flut+=not z2 or site not in z2 or (z2[site][3]&255)!=a
            if last is not None and a!=last:
                if a==1 and part==0 and on is None: on=up+x
                if a==0 and part==1 and off is None: off=up+x
            last=a
    return on,off,flut
def job(k):
    fn,end,rom=k; img=ROMS[rom]; sites={}; t0=time.time()
    for seed in range(1,90):
        g=Run(img,fn,seed).go()
        for s,v in(g or {}).items(): sites.setdefault(s,[]).append((seed,v))
    pool=sorted({x+d for a in range(fn&~3,(end+0x200)&~3,4) for x in[int.from_bytes(img[a:a+4],'big')] if 0xC0000<=x<0xE0000 and not x&3 for d in(-4,0,4)}); R=[]
    for s,L in sorted(sites.items()):
        for seed,(x,up,gap,_,_) in L[:30]:
            U,LO,GA=[],[],[]
            for c in pool:
                v=f32(img,c)
                if not(v==v and 1e-6<abs(v)<1e7): continue
                d=abs(v)*.01; g=Run(put(img,c,v+d),fn,seed).go()
                if not g or s not in g: continue
                du=g[s][1]-up; dl=(g[s][1]-g[s][2])-(up-gap); q=lambda z,w:abs(z-w)<.3*d
                if q(du,d): U.append(c)
                if q(dl,d) and not q(du,d): LO.append(c)
                if q(dl,-d) and q(du,0): GA.append(c)
            src=source(img,fn,seed,s,x)
            if src is None: continue
            base=sweep(img,fn,seed,s,src,up,gap)
            if base is None: continue
            e1=e2=None; g=abs(gap) or 1.
            if LO: e1=sweep(put(img,LO[0],f32(img,LO[0])+gap+g),fn,seed,s,src,up,g)
            elif GA: e1=sweep(put(img,GA[0],-g),fn,seed,s,src,up,g)
            if U: e2=sweep(put(img,U[0],f32(img,U[0])-gap-g),fn,seed,s,src,up-gap-g,g)
            R.append((fn,s,src,up,up-gap,U,LO,GA,base,e1,e2)); break
        else: R.append((fn,s,None,L[0][1][1],L[0][1][1]-L[0][1][2],[],[],[],None,None,None))
    print('   %06X %.0f s'%(fn,time.time()-t0),file=sys.stderr,flush=True); return rom,R
if __name__=='__main__':
    n=int(sys.argv[1]) if len(sys.argv)>1 else 4; C=callers(); ok=[]
    def say(a,c,t): ok.append(bool(c)); print(a,'PASS' if c else 'FAIL',t)
    with get_context('fork').Pool(n) as p: Z=p.map(job,[(a,b,'20.19c') for a,b in C],1)
    Q=collections.defaultdict(list); [Q[r].extend(x) for r,x in Z]
    N={}
    for t in defs.load().tables:
        if t.address:
            for i in range(0,16,4): N.setdefault(t.address+i,t.name+('' if i==0 else ' +%d'%(i//4)))
    nm=lambda L:' '.join('0x%06X%s'%(c,' ('+N[c]+')' if c in N else '') for c in L) or '-'
    r3=lambda t:'-' if t is None else '%s / %s%s'%(*('never' if x is None else '%.6g'%x for x in t[:2]),' FLUTTER' if t[2] else '')
    print('routine, return address | compared | upper number | lower number | gap number | limits upper / lower | on / off as it is | lower raised over the upper | upper lowered under the lower')
    for fn,s,src,up,lo,U,L,GA,b,e1,e2 in Q['20.19c']: print('%06X %06X | %s | %s | %s | %s | %.6g / %.6g | %s | %s | %s'%(fn,s,'not found' if src is None else 'fr%d'%src if src<8 else '[%04X]'%src,nm(U),nm(L),nm(GA),up,lo,r3(b),r3(e1),r3(e2)))
    D=[x for x in Q['20.19c'] if x[8]]; near=lambda a,b,g:a is not None and abs(a-b)<=.11*abs(g)+1e-4
    say('H1',len(D)==len(Q['20.19c']),'%d of %d calls of the helper reached and swept'%(len(D),len(Q['20.19c'])))
    say('H2',all(near(x[8][0],x[3],x[3]-x[4]) and near(x[8][1],x[4],x[3]-x[4]) for x in D),'each switches on at its upper limit and off at its lower one')
    a=[x for x in D if x[9]]; say('H3',a and all(near(x[9][0],x[3],x[3]-x[4]) and near(x[9][1],x[3],x[3]-x[4]) for x in a),'lower number raised over the upper: on and off both at the UPPER number (%d pairs)'%len(a))
    a=[x for x in D if x[10]]; say('H4',a and all(near(x[10][0],2*x[4]-x[3],x[3]-x[4]) and near(x[10][1],2*x[4]-x[3]-(x[3]-x[4] if x[7] else 0),x[3]-x[4]) for x in a),'upper number lowered under the lower: both at the new upper number; where the second number is a gap (%d) the lower limit goes down with it (%d pairs)'%(sum(bool(x[7]) for x in a),len(a)))
    say('H5',not any(t[2] for x in D for t in x[8:11] if t),'no flag flutters with the value held still')
    for r in list(ROMS)[1:]:
        d=sorted({'0x%06X %s: %.6g, 20.19c %.6g'%(c,N.get(c,''),f32(ROMS[r],c),f32(ROMS['20.19c'],c)) for x in D for c in x[5]+x[6]+x[7] if f32(ROMS[r],c)!=f32(ROMS['20.19c'],c)}); print('other numbers in',r,':','; '.join(d) or 'none')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
