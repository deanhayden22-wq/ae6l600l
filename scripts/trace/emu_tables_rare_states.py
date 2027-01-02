#!/usr/bin/env python3
"""Row 476: the 93 tables that changed nothing in item 668, once more: changed much further (to 0, half, one and a half, four times; a number that is 0: to +-10 and +-100), in the 17 situations of item 668 and in states not run there:
lowiam (IAM 0.4 and 0.6), knockcells (all learned knock cells at -3, IAM 0.4, learning mode 5: boost is cut), lost (MAF, MAP, intake air or coolant sensor lost), maplimit (pressure reading above its limit), launch (standstill, 4000 rpm, clutch down), neutral, clutch (clutch pressed, rpm rising), fastlift (rpm falls fast), coast (roll to a stop, pedal released),
idleload (load step at idle), hotcruise (coolant 101 C at 90 km/h), tgvlift (pedal released with the tumble valves shut), cranks (-15 and 50 C), hotair (intake air 65 C, IAM 0.7), startcold (-10 C).
emu_tables_rare_states.py SITUATION OUT.json;   emu_tables_rare_states.py show DIR;   emu_tables_rare_states.py save DIR : disassembly/maps/table_effects_rare.json, read by the page of item 662"""
import glob,json,os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_tables_that_seem_idle as X,emu_what_each_table_moves as P,emu_what_tables_move_more as M,emu_tables_without_effect_again as A,emu_undefined_tables_lever as L
K,W,I,E=M.K,M.W,M.I,M.E; WARM=M.WARM; F32=lambda v:D.bits(float(v))
def hot(c): c.hold(0x6354,4,F32(90)); return c
def lowiam():
    o=[]
    for v in(.4,.6): c=hot(K.Knock('20.19e',3500,2.)); c.hold(0x3234,4,F32(v)); c.drive(8000); o.append(('IAM %.1f'%v,c,None,600))
    return o
def knockcells():
    c=hot(K.Knock('20.19e',3500,2.)); c.hold(0x3234,4,F32(.4)); [c.hold(0x3248+8*i,4,F32(-3)) for i in range(35)]; c.hold(0x3244,1,5); c.drive(8000); return [('cells -3, learning mode 5',c,None,1500)]
def lost():
    o=[]
    for n,a,v in(('air flow lost',W.MAF,0),('pressure lost',W.MAP,0),('intake air lost',W.IAT,65535),('coolant lost',W.ECT,65535)):
        c=hot(K.Knock('20.19e',4400,2.2)); c.drive(6000); c.fault({a:v}); o.append((n,c,None,5000))
    return o
def maplimit(): c=hot(K.Knock('20.19e',4400,2.2)); c.drive(6000); c.fault({W.MAP:c.pressure(1950.)}); return [('pressure over limit',c,None,1500)]
def launch():
    st=lambda r:dict(rpm=r,pedal=4.4,map=900.,maf=K.volts('20.19e',.095*17.4*r/60),speed=0.); c=W.Car('20.19e',st(3000.),gear=1,force={**WARM,0x65D0:1,0x65B4:1}); c.drive(6000); s=[3000.]
    def go(c,ms,each):
        def f(cc,t):
            s[0]=max(900.,min(7200.,s[0]+(-2.5 if cc.b(0x7D80)&15==15 else 2.5)))
            if t%10==0: cc.state(st(s[0]))
            each(cc,t)
        c.drive(ms,f)
    return [('launch',c,go,2500)]
def moving(n,st,g,ms,force=None,warm=6000):
    """st(m) = driving state m ms after the start of the comparison"""
    c=W.Car('20.19e',st(0),gear=g,force={**WARM,**(force or {})}); c.drive(warm)
    def go(c,ms,each):
        t0=c.t
        def f(cc,t):
            if (t-t0)%10==0: cc.state(st(t-t0))
            each(cc,t)
        c.drive(ms,f)
    return [(n,c,go,ms)]
def S(r,v,ped,l): return dict(rpm=float(r),speed=float(v),pedal=ped,map=100+l*640,maf=K.volts('20.19e',max(1.6,r/60*l)))
def neutral(): return moving('neutral',lambda m:S(900+min(m,1500)*1.6 if m<2000 else 3300-(m-2000)*1.5,0,1.6 if m<1500 else .95,.5 if m<1500 else .2),6,3000,{0x65C0:1})
def clutch(): return moving('clutch, rpm rising',lambda m:{**S(2500,60,1.5,.6)} if m<300 else S(min(3600,2500+(m-300)*2.5),60,.95,.3),3,1800,{0x65D0:1,0x65B4:1})
def fastlift(): return moving('fast fall',lambda m:S(4500-max(0,m-1000)*3 if m<2200 else 900,90,.95 if m>200 else 1.5,.17 if m>200 else .6),4,2800,{0x65D0:0})
def coast(): return moving('roll to a stop',lambda m:S(max(800,1700-m*.25),max(0,28-m*.006),.95,.25),1,5500)
def idleload():
    c=I.Idle('20.19e',900.); c.run(16000)
    def go(c,ms,each):
        t0=c.t
        def f(cc,t):
            m=t-t0; cc.load=14. if 300<m<1500 else 0.; v=W.V(1.12) if 2200<m<2500 else W.V(.95); cc.good.update({W.PEDAL1:v,W.PEDAL2:v}); each(cc,t)
        c.run(ms,f)
    return [('load and blip at idle',c,go,4500)]
def hotcruise():
    o=[]
    for v in(90.,10.): c=W.Car('20.19e',S(2600,v,1.2,.5),gear=4,force={0x6354:90.,0x6350:101.,0x4144:101.}); c.drive(8000); o.append(('coolant 101, %d km/h'%v,c,None,1500))
    return o
def tgvlift():
    st=lambda m:dict(rpm=2400.-m*.2,speed=80.,pedal=E.P.ped(6) if m<100 or m>900 else .95,map=430. if m<100 or m>900 else 230.,maf=K.volts('20.19e',18. if m<100 or m>900 else 8.)); return moving('lift, valves shut',st,5,1800,warm=9000)
def cranks():
    o=[]
    for t in(-15.,50.):
        for n in(0,1): c=W.Car('20.19e',dict(rpm=250.,speed=0.,pedal=1.,map=700.,maf=1.4),gear=0,force={0x726C:1,0x65C0:1,**{a:t for a in(0x6354,0x6350,0x4144)}}); c.e.set({0x3200:8*n}); o.append(('crank %d C, %d'%(t,n),c,None,2000))
    return o
def hotair(): c=hot(K.Knock('20.19e',4400,2.2,iat=65.)); c.hold(0x3234,4,F32(.7)); c.drive(6000); return [('air 65 C, IAM 0.7',c,None,600)]
def startcold(): c=E.RS.Start(start=-10.); return [('start -10 C',c,lambda c,ms,each:c.run(ms,each),9000)]
NEW={k:globals()[k] for k in('lowiam','knockcells','lost','maplimit','launch','neutral','clutch','fastlift','coast','idleload','hotcruise','tgvlift','cranks','hotair','startcold')}; SIT={**{k:v for k,v in X.SIT.items() if k!='learning'},**NEW}
def far(t):
    f,lo,hi=A.FM[t.scaling.storagetype]; n=t.n_cells; w=t.byte_length//n; v=[struct.unpack_from(f,A.ROM,t.address+w*i)[0] for i in range(n)]; r={}
    G=[('%+d'%d,lambda x,d=d:x+d) for d in(10,-10,100,-100)] if not any(v) else [('to 0',lambda x:0),('half',lambda x:x*.5),('x1.5',lambda x:x*1.5),('x4',lambda x:x*4)]
    for k,g in G:
        q=[max(lo,min(hi,g(x))) for x in v]; q=q if f=='>f' else [round(x) for x in q]; ch=[(t.address+w*i,struct.pack(f,b)) for i,(a,b) in enumerate(zip(v,q)) if struct.pack(f,a)!=struct.pack(f,b)]
        if ch: r[k]=L.poke(ch)
    return r
def tables():
    sm=json.load(open(P.SMALL)); return {n:t for n,t in X.rest().items() if n not in sm}
def run(s):
    T=tables(); allt=P.tables(); D.OUT=M.out(s); o={}
    J={(n,k):f for n,t in T.items() for k,f in far(t).items()}
    for n,c,go,ms in SIT[s]():
        base=X.trial(c,[],ms,go); assert isinstance(base,list) and base and not isinstance(base[0],str); noise=set()
        for x in X.CONTROL:
            for f in far(allt[x]).values():
                d=X.trial(c,[f],ms,go,base); noise|=set(d) if not isinstance(d,str) else set()
        ks=list(J); kids=[]
        for w in range(8):
            r,q=os.pipe(); p=os.fork()
            if p==0:
                os.close(r)
                with os.fdopen(q,'w') as h:
                    def look(g):
                        d=X.trial(c,[J[k] for k in g],ms,go,base); z=d if isinstance(d,str) else [a for a in set(d)-noise if a<X.STACK or a>=0xC000]
                        if z and len(g)>1: look(g[:len(g)//2]); look(g[len(g)//2:])
                        elif z: h.write(json.dumps([g[0],z if isinstance(z,str) else sorted({a&~3 if a<0xC000 else a for a in z})[:30],len(z)])+'\n')
                    m=ks[w::8]; [look(m[i:i+6]) for i in range(0,len(m),6)]
                os._exit(0)
            os.close(q); kids.append((r,p))
        hit={}
        for r,p in kids:
            with os.fdopen(r) as h:
                for l in h: (t,k),z,m=json.loads(l); hit[t,k]=(z,m)
            os.waitpid(p,0)
        mv=D.compare(c,{k:J[k] for k in hit},ms,group=1,step=go) if hit else {}
        for (t,k),(z,m) in hit.items(): o.setdefault(t,{}).setdefault(n,{})[k]=dict(cells=z,n=m,moves=mv.get((t,k),{}))
    return o
if __name__=='__main__':
    if sys.argv[1] not in('show','save'): json.dump(run(sys.argv[1]),open(sys.argv[2],'w')); sys.exit(0)
    N={}
    for r in json.load(open(os.path.join(H,'..','..','disassembly','maps','decoded_labels.json')))['records']:
        if r['address'].startswith('0xFFFF'): N.setdefault(int(r['address'],16)&0xFFFF,r['name'])
    G={}; 
    for f in sorted(glob.glob(sys.argv[2]+'/*.json')):
        for t,v in json.load(open(f)).items(): G.setdefault(t,{}).update({(os.path.basename(f)[:-5],n):x for n,x in v.items()})
    K={}
    for t in tables():
        if t not in G:
            if sys.argv[1]=='show': print('NOTHING |',t)
            continue
        v=G[t]; mv=[(n,k,y['moves']) for n,x in v.items() for k,y in x.items() if y['moves']]; n,x=min(v.items(),key=lambda z:min(y['n'] for y in z[1].values())); y=min(x.values(),key=lambda y:y['n'])
        if sys.argv[1]=='save':
            best=sorted(mv,key=lambda z:(z[1] not in('half','x1.5'),len(z[2])))[:2]; K[t]='; '.join('%s, %s: %s'%(n[1],{'x1.5':'raised by half','x4':'times four','half':'halved'}.get(k,'set '+k if k=='to 0' else k),', '.join('%s %s'%(a,b if isinstance(b,str) else '%+.2f'%b) for a,b in list(d.items())[:4])) for n,k,d in best) if mv else '%s: inner cells only, %s'%(n[1],', '.join('`[%04X]` %s'%(a,N.get(a,'')) for a in y['cells'][:2])); continue
        print(('MOVES' if mv else 'INSIDE'),'|',t,'|',' ; '.join('%s %s: %s'%(n[1],k,', '.join('%s %s'%z for z in d.items())) for n,k,d in mv[:4])[:330] if mv else '%d situations, %s: %s'%(len(v),n[1],', '.join('[%04X] %s'%(a,N.get(a,'')) for a in y['cells'][:3]) if not isinstance(y['cells'],str) else y['cells']))
    if sys.argv[1]=='save': json.dump(K,open(P.RARE,'w'),indent=0,sort_keys=True); print(len(K),'tables act in rare states or when changed far')
