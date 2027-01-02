#!/usr/bin/env python3
"""Row 478: after knock, how long does the timing stay low, and which table sets that?  Whole program of 20.19e, steady 3500 rpm at load 2.0 and 1.2 (the learned table and the quick correction), 20 or 60 s after the last knock.
Cases: 1, 3 and 30 knocks.  Measured: lowest value and the time until FBKC, FLKC are 0 and IAM is 1 again.  Every table of "Ignition Timing - Knock Control" is halved and raised by half, one at a time."""
import json,os,signal,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_what_each_table_moves as P,emu_tables_without_effect_again as A,emu_knock_whole_program as K
CASE=((3500,2.,1,20000),(3500,1.2,1,20000),(3500,2.,3,20000),(3500,2.,30,60000))
def watch(c,n,ms):
    """(name: lowest, ms of the last moment away from its rest) and the timing lost in degree-seconds"""
    z={'FBKC':[0.,0],'FLKC':[0.,0],'IAM':[1.,0]}; lost=[0.]; c.hits(n); t0=c.t; r=c.f(0x7E90)
    def each(cc,t):
        if t%10: return
        for k,a,rest in(('FBKC',0x81F0,0.),('FLKC',0x828C,0.),('IAM',0x3234,1.)):
            v=cc.f(a)
            if v<z[k][0]: z[k][0]=round(v,2)
            if v<rest-1e-3: z[k][1]=t-t0
        lost[0]+=max(0.,r-cc.f(0x7E90))*.01
    c.drive(ms,each); return dict(z,lost=round(lost[0],1),end=round(c.f(0x7E90)-r,2))
def fork(c,f,n,ms):
    r,q=os.pipe(); p=os.fork()
    if p==0:
        os.close(r); signal.alarm(300)
        try:
            if f: f(c)
            s=json.dumps(watch(c,n,ms))
        except BaseException as e: s=json.dumps(repr(e)[:80])
        os.write(q,s.encode()); os._exit(0)
    os.close(q); b=b''
    while (x:=os.read(r,65536)): b+=x
    os.close(r); os.waitpid(p,0); return json.loads(b) if b else 'died'
def work(k):
    case,w,of=k; rpm,l,n,ms=case; c=K.Knock('20.19e',rpm,l); c.hold(0x6354,4,D.bits(90.)); c.drive(8000); o={}
    if w==0: o['as it is']=fork(c,None,n,ms)
    T=[(t.name,x,f) for t in P.tables().values() if t.category=='Ignition Timing - Knock Control' for x,f in A.edits(t).items() if x in('half','x1.5')]
    for a,b,f in T[w::of]: o[a+' | '+b]=fork(c,f,n,ms)
    return case,o
if __name__=='__main__':
    R={}
    with Pool(9) as p:
        for c,o in p.imap_unordered(work,[(c,w,4) for c in reversed(CASE) for w in range(4)],1): R.setdefault(c,{}).update(o)
    say=lambda v:v if isinstance(v,str) else ' '.join('%s %.2f, %.1f s;'%(k,*[v[k][0],v[k][1]/1000]) for k in('FBKC','FLKC','IAM') if v[k][1])+' lost %.1f degree-seconds, still %+.2f at the end'%(v['lost'],v['end'])
    for c in CASE:
        b=R[c].pop('as it is'); print('%d rpm, load %.1f, %d knock(s), %d s\n   as it is: %s'%(*c[:3],c[3]/1000,say(b)))
        for k,v in sorted(R[c].items()):
            if isinstance(v,str) or abs(v['lost']-b['lost'])>.3 or any(abs(v[x][1]-b[x][1])>200 or abs(v[x][0]-b[x][0])>.02 for x in('FBKC','FLKC','IAM')): print('   %-66s %s'%(k,say(v)))
