#!/usr/bin/env python3
"""What does a new ROM file do on the running engine?  Takes two files, runs the whole program of the first at 132 steady points and 18 situations (the seven points the car uses most, pedal press, full pull, lift, starts, cruise, idle, knock, cold, hot, rev limit, top speed ...), then puts the bytes of the second in and lists what moves: load, timing, mixture, injector time, throttle plate, torque request, wastegate duty, boost target, cam.
    python3 scripts/compare_on_engine.py OLD.bin NEW.bin [situation ...]        names like 20.19e also work;  about 7 minutes; 'steady' is one of the situations
One line per situation for all edits together, then one line per changed table alone.  No line = nothing moved.  It is an emulation with a simple engine model: it shows what the ECU asks for, not power, knock or real boost.  Nothing in rom/ is changed."""
import os,re,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[os.path.join(H,'trace'),H]
import change_and_compare as D,emu_editor_limits as R
GRID=[(r,l) for r in(1600,1900,2200,2600,3000,3400,3800,4200,4600,5000,5600,6200) for l in(.3,.5,.7,.9,1.1,1.3,1.5,1.7,1.9,2.2,2.6)]
NAMES={'road':'points used most on the road','press':'pedal press','pull':'full pull','lift':'pedal lift','crank':'cranking 20 C','start':'start at 20 C','cruise':'cruise','hot':'hot, high load','idle':'idle','cruisemaps':'light cruise, valves shut','coldstart':'start at 0 C','mild':'start at 50 C','cold':'driving, coolant 40 C','knock':'after knock','gear1':'1st gear, high load','gear5':'5th gear, high load','revlimit':'rev limit','topspeed':'215 to 245 km/h'}
def rom(x): return open(x if os.path.exists(x) else os.path.join(H,'..','rom','AE5L600L 20g rev %s.bin'%x),'rb').read()
def blocks(a,b):
    """{name of the changed table: [(address, bytes)]}; bytes no definition claims go under 'no definition'"""
    import defs; own={}
    for t in defs.load().tables:
        if t.address and t.byte_length:
            for x in range(t.address,t.address+t.byte_length): own.setdefault(x,t.name)
        for ax in(t.axes or []):
            if getattr(ax,'address',None) and getattr(ax,'byte_length',None):
                for x in range(ax.address,ax.address+ax.byte_length): own.setdefault(x,t.name+' (axis)')
    o={}
    for x in range(len(a)):
        if a[x]!=b[x] and not 0xFFB80<=x<0x100000: o.setdefault(own.get(x,'no definition, 0x%05X..'%(x&~0xFF)),[]).append((x,b[x:x+1]))
    return o
def one(k):
    s,a,b=k; A,B=rom(a),rom(b); R.ROMS['20.19e']=A
    import emu_undefined_tables_lever as L,emu_what_each_table_moves as P,emu_what_tables_move_more as M,emu_tables_without_effect_again as T
    for m in(L,T):
        if hasattr(m,'ROM'): m.ROM=A
    def road():
        import emu_tables_at_real_points as RP
        return [(n,RP.car(n),None,800) for n in RP.LOG]
    SIT={'road':road,**P.RUN,**{x:getattr(M,x) for x in M.SIT}}; D.OUT=M.out(s) if s!='road' else M.bare; o=[]; bl=blocks(A,B)
    for n,c,go,ms in SIT[s]():
        J={'ALL':L.poke([x for v in bl.values() for x in v])}; J.update({t:L.poke(v) for t,v in bl.items()}); r=D.compare(c,J,min(ms,8000),workers=2,group=4,step=go); o.append((n,r))
    return s,o
def steady(k):
    """all edits at once at one steady point, warm engine: {output: change}"""
    a,b,r,l=k; A,B=rom(a),rom(b); R.ROMS['20.19e']=A
    import emu_undefined_tables_lever as L,emu_knock_whole_program as K
    K.XY.clear(); c=K.Knock('20.19e',r,l); c.hold(0x6354,4,D.bits(90.)); c.drive(5000); s=lambda f:D.trial(c,f,1200,lambda c,ms,each:(c.drive(ms-20),c.drive(20,each))); return k[2:],D.differ(s([L.poke([x for v in blocks(A,B).values() for x in v])]),s([]))
if __name__=='__main__':
    a,b=sys.argv[1:3]; S=sys.argv[3:] or ['steady',*NAMES]; bl=blocks(rom(a),rom(b)); print('%s -> %s: %d changed bytes outside the checksum table, in %d places'%(a,b,sum(map(len,bl.values())),len(bl)))
    for t,v in bl.items(): print('   %4d bytes  %s'%(len(v),t))
    say=lambda d:', '.join('%s %s'%(k,v if isinstance(v,str) else '%+.2f'%v if abs(v)<100 else '%+.0f'%v) for k,v in d.items())
    if 'steady' in S:
        S.remove('steady')
        with Pool(9) as p: G=p.map(steady,[(a,b,*g) for g in GRID],1)
        q=[g for g in G if g[1]]; print('\n%d steady points, 1600 to 6200 rpm, load 0.3 to 2.6, all edits together%s'%(len(G),': something moves at %d'%len(q) if q else ': nothing moves'))
        for (r,l),d in q: print('   %5d rpm, load %.1f   %s'%(r,l,say(d)))
    with Pool(4) as p:
        for s,o in p.imap(one,[(s,a,b) for s in S],1):
            for n,r in o:
                print('\n%s (%s)%s'%(NAMES[s],n,': '+say(r['ALL']) if 'ALL' in r else ': nothing moves'),flush=True)
                for t,d in r.items():
                    if t!='ALL': print('      %-60s %s'%(t[:60],say(d)))
