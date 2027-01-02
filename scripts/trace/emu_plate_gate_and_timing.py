#!/usr/bin/env python3
"""Row 444: what the plate-low flag [6254] does to timing.  Held at 1 with the pedal down in the whole program of 20.19e: which timing terms change, warm and cold; and when the flag is 1 by itself (pedal released and pressed again).
Nothing in rom/ is changed."""
import json,os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K,emu_idle_whole_program as I,change_and_compare as D
TERM={int(r['address'],16)&0xFFFF:r['name'] for r in json.load(open(os.path.join(H,'..','..','disassembly/maps/decoded_labels.json')))['records'] if r['kind']=='ram'}
def fork(c,f):
    r,q=os.pipe(); p=os.fork()
    if p==0: os.close(r); os.write(q,json.dumps(f(c)).encode()); os._exit(0)
    os.close(q); b=b''
    while (x:=os.read(r,65536)): b+=x
    os.close(r); os.waitpid(p,0); return json.loads(b)
def terms(hold):
    def f(c):
        if hold is not None: c.hold(0x6254,1,hold)
        c.drive(1000); return {a:round(c.f(a),2) for a in range(0x7E90,0x8290,4) if abs(c.f(a))<1e4}
    return f
if __name__=='__main__':
    ok=[]
    def say(n,g,t): ok.append(bool(g)); print(n,'PASS' if g else 'FAIL',t)
    big={}
    for ect in(90.,40.,10.):
        for rpm,l in((2800,1.),(4400,2.4)):
            c=K.Knock('20.19e',rpm,l); c.hold(0x6354,4,D.bits(90.)); [c.hold(a,4,D.bits(ect)) for a in(0x6350,0x4144)]; c.drive(6000)
            a,b=fork(c,terms(None)),fork(c,terms(1)); d={k:round(b[k]-a[k],2) for k in a if k in b and abs(b[k]-a[k])>.05}; big[ect,rpm]=d.get('32400',d.get(str(0x7E90),0))
            print('coolant %d C, %d rpm, load %.1f: timing %.1f, flag held at 1: %.1f |'%(ect,rpm,l,a[str(0x7E90)],b[str(0x7E90)]),', '.join('[%04X] %s %+g'%(int(k),TERM.get(int(k),'?'),v) for k,v in d.items() if not 0x7E90<int(k)<0x7EB0))
    c=K.Knock('20.19e',2800,1.); c.hold(0x6354,4,D.bits(90.)); c.drive(4000); log=[]; last=[c.b(0x6254)]; t0=c.t
    def each(cc,t):
        v=cc.b(0x6254)
        if v!=last[0]: log.append((t-t0,v,round(cc.f(0x62DC)/.84,1))); last[0]=v
    print('pedal down: flag',last[0]); c.state(dict(rpm=2800.,speed=80.,pedal=I.PED0,map=180.,maf=K.volts('20.19e',6.))); c.drive(2500,each); n=len(log); c.at(2800,1.); c.drive(1500,each); print('released at 0 ms, pressed at 2500 ms: (ms, flag, plate %)',log)
    say('G0',n==1 and log[0][1]==1 and len(log)==2 and log[1][1]==0,'the flag is 1 with the plate shut and 0 again when it opens'); say('G1',log[1][0]-2500<150,'it is 0 %d ms after the press'%(log[1][0]-2500)); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
