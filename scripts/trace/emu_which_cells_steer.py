#!/usr/bin/env python3
"""Row 441: the RAM cells whose name (items 444 to 449) only says who writes them: does any of them steer the engine?
The whole program of 20.19e runs warm at two points.  In a copy of the running machine one cell is held at another value for 0.4 s, and timing, fuel, throttle, boost and cam are compared with the copy that was left alone.
A cell that changes nothing here can still matter elsewhere (start, faults, other speeds).  About 3 minutes: 2 points x some 2000 cells.  Nothing in rom/ is changed."""
import json,os,re,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K
ROOT=os.path.join(H,'..','..'); OUT=(('load',0x63F8,.02),('timing',0x7E90,.3),('mixture factor',0x7310,.01),('pulse us',0x7D94,40.),('plate',0x8CE0,.5),('torque request',0x8558,3.),('duty',0x5C98,1.),('boost target mm',0x5CA4,10.),('cam target',0x9244,.5))
def cells():
    o={}
    for r in json.load(open(ROOT+'/disassembly/maps/decoded_labels.json'))['records']:
        m=re.match(r'(u8|s8|u16|s16|32 bit|f32|u32)\b',r['comment'])
        if r['kind']=='ram' and 444<=r.get('item',0)<=449 and m and r.get('cluster') in('cells_sensor_messages','cells_throttle_boost_cams') and int(r['address'],16)&0xFFFF>=0x4000: o[int(r['address'],16)&0xFFFF]=({'u8':1,'s8':1,'u16':2,'s16':2}.get(m.group(1),4),r['name'],r['comment'])
    return o
f2=lambda x:struct.unpack('>f',struct.pack('>I',x&0xFFFFFFFF))[0]
def other(c,a,n):
    v=c.e.read(0xFFFF0000|a,n) if hasattr(c.e,'read') else 0
    if n==1: return (1-v) if v<2 else 0
    if n==2: return 0 if v else 200
    x=f2(v); return struct.unpack('>I',struct.pack('>f',x*1.5+1 if abs(x)<1e7 and (x==0 or abs(x)>1e-6) else 1.))[0]
def see(c): return [c.f(a) for _,a,_ in OUT]
def point(c,C):
    """forks: each worker copy of the warm machine forks once more per cell, so every cell starts from the same state"""
    W_=9; A=sorted(C); R={}; kids=[]
    for w in range(W_):
        r,q=os.pipe()
        if os.fork()==0:
            os.close(r)
            with os.fdopen(q,'w') as out:
                for a in [None]+A[w::W_]:
                    r2,q2=os.pipe(); p=os.fork()
                    if p==0:
                        os.close(r2)
                        try:
                            if a is not None: c.hold(a,C[a][0],other(c,a,C[a][0]))
                            lo=see(c); hi=list(lo)
                            def f(cc,t):
                                v=see(cc); lo[:]=map(min,lo,v); hi[:]=map(max,hi,v)
                            c.drive(400,f); s=json.dumps([a,lo,hi])
                        except BaseException as e: s=json.dumps([a,repr(e)[:80],0])
                        os.write(q2,s.encode()); os._exit(0)
                    os.close(q2); b=b''
                    while (x:=os.read(r2,65536)): b+=x
                    os.close(r2); os.waitpid(p,0); out.write((b.decode() or json.dumps([a,'died',0]))+'\n')
            os._exit(0)
        os.close(q); kids.append(r)
    for r in kids:
        with os.fdopen(r) as h:
            for l in h: a,lo,hi=json.loads(l); R[a]=(lo,hi)
    while True:
        try: os.wait()
        except ChildProcessError: break
    return R
if __name__=='__main__':
    C=cells(); print(len(C),'cells tried'); T=open(ROOT+'/docs/corrections.md').read(); hit={}; dead=0; base_ok=True
    for w,rpm,l in(('2800 rpm, load 1.0',2800,1.),('4400 rpm, load 2.4',4400,2.4)):
        c=K.Knock('20.19e',rpm,l); c.hold(0x6354,4,0x42B40000); c.drive(6000); R=point(c,C); lo0,hi0=R[None]
        for a,(lo,hi) in R.items():
            if a is None: continue
            if isinstance(lo,str): dead+=1; continue
            d=[(n,max(h-h0,l0-l_,key=abs) if max(h-h0,l0-l_)>t else 0) for (n,_,t),l_,h,l0,h0 in zip(OUT,lo,hi,lo0,hi0)]; d=[(n,round(x,2)) for n,x in d if x]
            if d: hit.setdefault(a,{})[w]=d
    print(dead,'runs that stopped'); new=[a for a in hit if '[%04X]'%a not in T and '%04X'%a not in T]; print(len(hit),'cells change an output;',len(new),'of them are in no item of corrections.md')
    for a in sorted(hit): print('  %s[%04X] %s | %s | %s'%('NEW ' if a in new else '    ',a,C[a][1],hit[a],C[a][2][:170]))
