#!/usr/bin/env python3
"""Change one thing in a copy of a running whole program and compare timing, fuel, throttle, boost and cam with an untouched copy (rows 441 to 447).
compare(c, jobs) forks the warm machine c; jobs = {key: function(machine)}.  Jobs are tried in groups first; a group that changes anything is halved until single jobs are left, so two changes that cancel each other exactly would be missed.
Answer: {key: {output: largest difference}}, keys without an effect left out; 'stopped' where the program did not run on."""
import json,os,signal,struct
OUT=(('load',0x63F8,.02),('timing',0x7E90,.3),('mixture factor',0x7310,.01),('pulse us',0x7D94,40.),('plate',0x8CE0,.5),('torque request',0x8558,3.),('duty',0x5C98,1.),('boost target mm',0x5CA4,10.),('cam target',0x9244,.5))
bits=lambda v:struct.unpack('>I',struct.pack('>f',v))[0]
def see(c): return [c.f(a) for _,a,_ in OUT]
def trial(c,fs,ms,step):
    """one forked copy: apply the changes, run, give back the lowest and highest value of every output"""
    r,q=os.pipe(); p=os.fork()
    if p==0:
        os.close(r); signal.alarm(20+ms//150)   # a change that makes the program spin counts as 'died'
        try:
            for f in fs: f(c)
            lo=see(c); hi=list(lo)
            def each(cc,t):
                v=see(cc); lo[:]=map(min,lo,v); hi[:]=map(max,hi,v)
            step(c,ms,each); s=json.dumps([lo,hi])
        except BaseException as e: s=json.dumps(repr(e)[:80])
        os.write(q,s.encode()); os._exit(0)
    os.close(q); b=b''
    while (x:=os.read(r,65536)): b+=x
    os.close(r); os.waitpid(p,0); return json.loads(b) if b else 'died'
def differ(a,b):
    if isinstance(a,str): return {'stopped':a}
    o={}
    for (n,_,t),l,h,l0,h0 in zip(OUT,*a,*b):
        d=max(h-h0,l-l0,key=abs)
        if not abs(d)<=t: o[n]=round(d,2)
    return o
def compare(c,jobs,ms=400,workers=9,group=8,step=None):
    step=step or (lambda c,ms,each:c.drive(ms,each)); K=list(jobs); kids=[]; R={}
    base=trial(c,[],ms,step); assert not isinstance(base,str),base
    for w in range(workers):
        r,q=os.pipe()
        p=os.fork()
        if p==0:
            os.close(r)
            with os.fdopen(q,'w') as out:
                def go(ks):
                    d=differ(trial(c,[jobs[k] for k in ks],ms,step),base)
                    if d and len(ks)>1: go(ks[:len(ks)//2]); go(ks[len(ks)//2:])
                    elif d: out.write(json.dumps([K.index(ks[0]),d])+'\n')
                mine=K[w::workers]; [go(mine[i:i+group]) for i in range(0,len(mine),group)]; out.write('"end"\n')
            os._exit(0)
        os.close(q); kids.append((r,p))
    ends=0
    for r,p in kids:
        with os.fdopen(r) as h:
            for l in h:
                x=json.loads(l)
                if x=='end': ends+=1
                else: R[K[x[0]]]=x[1]
        os.waitpid(p,0)
    assert ends==workers,'a worker stopped early'
    return R
def hold_other(a,n,kind='u'):
    """hold cell a at another value than the one it has now: flags flipped, numbers raised by half and one (or set to 0)"""
    def f(c):
        v=c.e.raw(a,n)
        if n==1: w=(1-v) if v<2 else 0
        elif n==2: w=0 if v else 200
        else:
            x=struct.unpack('>f',struct.pack('>I',v))[0]; w=bits(x*1.5+1) if (x==0 or 1e-6<abs(x)<1e7) else bits(1.)
        c.hold(a,n,w)
    return f
