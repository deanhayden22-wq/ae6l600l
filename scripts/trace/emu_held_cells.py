#!/usr/bin/env python3
"""Row 475: which memory cells does the whole program hold still (log_replay.NORMAL, whole_car.Car), and does one of them hide something, as the cranking flag did (item 661)?
In each of the 18 situations of items 662 to 667 one held cell at a time is let go, and the run is compared with an untouched copy: what the program itself then writes there, and what moves.
emu_held_cells.py OUT.json [SITUATION ...]  runs;  emu_held_cells.py show OUT.json;  emu_held_cells.py feed OUT.json [SITUATION ...]  does the same with the converter channels nothing feeds."""
import json,os,signal,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_what_each_table_moves as P,emu_what_tables_move_more as M
SIT={**P.RUN,**{s:getattr(M,s) for s in M.SIT}}; FED={0x6624,0x679C,0x65FC,0x6600}   # engine and road speed are the situation itself
def held(c): return {a:c.e.c.flen[a] for a in range(0x2000,0xC000) if c.e.c.flen[a] and a not in FED}
def value(c,a,n): v=c.e.raw(a,n); return round(struct.unpack('>f',struct.pack('>I',v))[0],3) if n==4 else v
def one(c,go,ms,a,n):
    r,q=os.pipe(); p=os.fork()
    if p==0:
        os.close(r); signal.alarm(30+ms//100)
        try:
            b=value(c,a,n)
            if a: c.e.free(a)
            lo=D.see(c); hi=list(lo); seen=set()
            def each(cc,t):
                v=D.see(cc); lo[:]=map(min,lo,v); hi[:]=map(max,hi,v)
                if len(seen)<6: seen.add(value(cc,a,n))
            (go or (lambda c,ms,each:c.drive(ms,each)))(c,ms,each); s=json.dumps([[lo,hi],b,sorted(seen),value(c,a,n),{k:v for k,v in list(c.e.bad.items())[:2]}])
        except BaseException as e: s=json.dumps(repr(e)[:90])
        os.write(q,s.encode()); os._exit(0)
    os.close(q); b=b''
    while (x:=os.read(r,65536)): b+=x
    os.close(r); os.waitpid(p,0); return json.loads(b) if b else 'died'
def feed(s):
    """every converter channel the car does not feed (it stays at half scale), once near 0 and once near 5 V; and the second chip's pin [65A2] at 1"""
    D.OUT=M.out(s); o={}
    for n,c,go,ms in SIT[s]():
        ms=min(ms,6000); fed={a for a,v in c.good.items() if v!=0x8000}|{0x4024,0x4028,0x4040,0x4042,0x4036,0x4038,0x403A,0x4046}
        J={('%04X'%a,w):(lambda c,a=a,v=v:c.good.update({a:v})) for a in range(0x4024,0x4064,2) if a not in fed for w,v in(('low',0x0A00),('high',0xF600))}
        J[('65A2','1')]=lambda c:c.e.set({0x65A2:1})
        for (a,w),d in D.compare(c,J,ms,group=8,workers=9,step=go).items(): o['%s|%s %s'%(n,a,w)]=dict(moves=d)
    return s,o
def run(s):
    D.OUT=M.out(s); o={}
    for n,c,go,ms in SIT[s]():
        ms=min(ms,6000); base=one(c,go,ms,0x2000,1)
        for a,l in held(c).items():
            x=one(c,go,ms,a,l); o['%s|%04X'%(n,a)]=dict(held=x[1],free=x[2],last=x[3],moves=D.differ(x[0],base[0])) if not isinstance(x,str) else dict(moves={'stopped':x})
    return s,o
if __name__=='__main__':
    if sys.argv[1]=='show':
        R=json.load(open(sys.argv[2])); by={}
        for s,o in R.items():
            for k,v in o.items(): by.setdefault(k.split('|')[1],[]).append((k.split('|')[0],v))
        for a in sorted(by):
            d=[(n,v) for n,v in by[a] if v['moves']]; h={str(v.get('held')) for _,v in by[a]}; f={str(x) for _,v in by[a] for x in v.get('free',[])}
            print('[%s] held %s | let go: %s | moves something in %d of %d'%(a,','.join(sorted(h)[:4]),','.join(sorted(f)[:8]),len(d),len(by[a])))
            for n,v in d: print('     ',n,v['moves'],v.get('free'))
    elif sys.argv[1]=='feed':
        R={}
        for s in sys.argv[3:] or [s for s in SIT if s!='learning']: k,o=feed(s); R[k]=o
        json.dump(R,open(sys.argv[2],'w'))
        by={}
        for s,o in R.items():
            for k,v in o.items(): by.setdefault(k.split('|')[1],[]).append((k.split('|')[0],v['moves']))
        for a in sorted(by): print('[%s]'%a,'; '.join('%s %s'%x for x in by[a])[:600])
    else:
        S=sys.argv[2:] or [s for s in SIT if s!='learning']
        with Pool(9) as p: R=dict(p.imap_unordered(run,S,1))
        json.dump(R,open(sys.argv[1],'w')); print(len(R),'situations')
