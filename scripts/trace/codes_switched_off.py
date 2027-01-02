#!/usr/bin/env python3
"""Row 555: did edits of the tune switch off codes without meaning to?  For every function that reports a code (calls 0x09ED90):
 1. its constants and tables that differ between stock and 20.19e;
 2. all RAM cells (as 32 bit) that move in stock but stand still in 20.19e, in six situations of the whole program (front sensor 6 % lean and 6 % rich, idle, cruise, pull, lift).
Codes are the numbers loaded into r4 in the function that are switched on in 20.19e.   codes_switched_off.py [workers]"""
import json,os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import desc_types as T,clears_after_repair as C,emu_fuel_learning_maf as F,emu_what_tables_move_more as M
import emu_editor_limits as L
FN={int(f['entry'],16):f for f in json.load(open(os.path.join(H,'..','..','disassembly','maps','function_census.json')))['functions']}
TEST=[a for a,f in FN.items() if '0x09ED90' in f['callees']];  S,E=L.ROMS['stock'],L.ROMS['20.19e']
def part(a):
    """the test and the functions only it calls"""
    return [a]+[int(c,16) for c in FN[a]['callees'] if int(c,16) in FN and len(FN[int(c,16)]['callers'])==1]
PARTS={b for a in TEST for b in part(a)}
def numbers(a):
    o=set()
    for b in part(a):
        f=FN[b]
        for x in range(b,int(f['end'],16),2):
            w=int.from_bytes(E[x:x+2],'big')
            if w>>8==0xE4: o.add(w&255)
            if w>>8==0x94: o.add(int.from_bytes(E[x+4+2*(w&255):x+6+2*(w&255)],'big'))
    return o
def cells(): return list(range(0x2000,0xBFA0,4))
def names(a,rec): return sorted({C.C.name(rec[n][0]) for n in numbers(a) if n in rec and E[0x9A770+n]==1 and S[0x9A770+n]==1})
def run(k):
    v,sit=k; A=cells(); lo={}; hi={}
    def see(c,t):
        if t%200: return
        for a in A:
            x=c.f(a)
            if x==x: lo[a]=min(x,lo.get(a,x)); hi[a]=max(x,hi.get(a,x))
    if sit in('lean','rich'):
        c=F.Fuel(v,2800,.6,**({} )).warm(); c.flex*=1.06 if sit=='lean' else .94; t=0
        for i in range(300): c.run(200); see(c,0)
    else:
        for n,c,go,ms in R[sit](v): c.drive(ms,(lambda cc,t,g=go:(g(cc,t) if g else None,see(cc,t))))
    return v,sit,lo,hi
def sits():
    W=M.W; ST=M.WARM
    def one(v,a,b=None,ms=6000):
        c=W.Car(v,a,force=ST); c.drive(4000); return [('x',c,(lambda cc,t:cc.state(b) if b and (t-4000)%2000==0 else None),ms)]
    I=dict(rpm=800,pedal=1.,map=250,maf=1.25,speed=0); K=dict(rpm=2800,pedal=1.4,map=420,maf=2.1,speed=100); P=dict(rpm=4500,pedal=3.,map=1500,maf=4.,speed=120)
    return {'idle':lambda v:one(v,I),'cruise':lambda v:one(v,K),'pull':lambda v:one(v,K,P),'lift':lambda v:one(v,K,{**K,'pedal':1.,'map':230,'maf':1.4})}
R=sits()
if __name__=='__main__':
    C.recs('P0171'); rec=C.C.records(E); print(len(TEST),'functions report codes')
    print('\n1. constants and tables of a test that differ from stock')
    for a in TEST:
        o=[]
        for b in part(a):
            f=FN[b]
            for x in f['cal']:
                y=int(x,16)
                if 0xC0000<=y<0xF0000 and S[y:y+2]!=E[y:y+2]: o.append('%06X'%y)
            for x in f['descriptors']:
                y=int(x,16)
                try:
                    if T.read_table(S,y)!=T.read_table(E,y): o.append('table %06X'%y)
                except Exception: pass
        if o: print('   %06X'%a,', '.join(sorted(set(o))),'| codes on in both:',', '.join(names(a,rec)) or 'none')
    J=[(v,s) for s in('lean','rich',*R) for v in('stock','20.19e')]; Z={v:({},{}) for v in('stock','20.19e')}
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for v,s,lo,hi in p.imap_unordered(run,J,1):
            for a in lo: z=Z[v]; z[0][a]=min(lo[a],z[0].get(a,lo[a])); z[1][a]=max(hi[a],z[1].get(a,hi[a]))
    print('\n2. cells that move in stock and stand still in 20.19e'); q=json.load(open(os.path.join(H,'..','..','disassembly','maps','decoded_labels.json')))['records']; N={int(r['address'],16)&0xFFFF:r['name'] for r in q if r['kind']=='ram'}
    for a in cells():
        s,e=[(Z[v][0].get(a),Z[v][1].get(a)) for v in('stock','20.19e')]
        if None in s or None in e or s[0]==s[1] or e[0]!=e[1] or max(map(abs,s))>1e7 or max(map(abs,s))<1e-6: continue
        u=sorted({'%06X'%t for t,f in FN.items() if any(a<=(int(r,16)&0xFFFF)<a+4 for r in f['ram'])}); w=[x for x in u if int(x,16) in PARTS]
        print('   %04X %s: stock %g to %g, 20.19e %g | functions naming it: %d, of tests: %s'%(a,N.get(a,''),*s,e[0],len(u),', '.join(w) or 'none'))
