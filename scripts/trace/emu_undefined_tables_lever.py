#!/usr/bin/env python3
"""Row 442: every table no definition names, raised by a tenth of its largest value (all cells), one at a time, in the running whole program of 20.19e.  Which move timing, fuel, throttle, boost or cam within half a second, and by how much?
Four states: 2800 rpm / load 1.0, 4400 rpm / load 2.4, idle at 90 C, idle at 20 C.  Flat tables of zeros are left out.  Changes are made in memory only; nothing in rom/ is changed."""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','mapping')]
import change_and_compare as D,desc_types as T,emu_editor_limits as M,emu_knock_whole_program as K,emu_idle_whole_program as I,rom_checksum as Z
FMT={0:('>f',4),4:('>B',1),8:('>H',2),12:('>b',1),16:('>h',2)}; LIM={4:(0,255),8:(0,65535),12:(-128,127),16:(-32768,32767)}
def undefined():
    """descriptor addresses whose data no definition names (table_triage.py, which also throws out false descriptors)"""
    import table_triage as Y
    r=Y.triage(os.path.join(H,'..','..','rom','AE5L600L 20g rev 20.19c.bin')); r=r[0] if isinstance(r,tuple) else r
    return sorted(int(x[k],16) if isinstance(x[k:=next(k for k in('addr','address','desc','record') if k in x)],str) else x[k] for x in r)
def raised(rom,a):
    """list of (address, bytes) with every cell raised by a tenth of the largest magnitude in the table; None for a table of zeros"""
    t=T.read_table(rom,a); tc=t['typecode']; f,w=FMT[tc]; v=[x for r in t['values'] for x in (r if isinstance(r,list) else [r])]; big=max(abs(x) for x in v)
    if not big or not big<1e9: return None
    dp=struct.unpack_from('>I',rom,a+(12 if t['dim']=='2D' else 8))[0]; o=[]
    for i,x in enumerate(v):
        y=x+.1*big
        if tc:
            sc,bi=(t['scale'],t['bias']) if t['scale'] is not None else (1.,0.); y=round((y-bi)/sc); lo,hi=LIM[tc]; y=max(lo,min(hi,y))
        o.append((dp+i*w,struct.pack(f,y)))
    return o
def poke(ch):
    """write the bytes and put the stored sums of their ROM regions right: the program sums some regions again while it runs and stops the fuel after 32 bad answers (item 299)"""
    def f(c):
        rom=c.e.c.rom; word=lambda a:int.from_bytes(bytes(rom[a:a+4]),'big'); W={(a+i)&~3 for a,b in ch for i in range(len(b))}; old={w:word(w) for w in W}
        for a,b in ch:
            for i,x in enumerate(b): rom[a+i]=x
        for _,o,s,e,v in Z.records(bytes(rom)):
            d=sum(word(w)-old[w] for w in W if s<=w<e)
            if s!=e and d:
                for i,x in enumerate(((v-d)&0xFFFFFFFF).to_bytes(4,'big')): rom[o+8+i]=x
    return f
def points():
    """(name, warm machine, how to run it on)"""
    for n,r,l in(('2800/1.0',2800,1.),('4400/2.4',4400,2.4)):
        c=K.Knock('20.19e',r,l); c.hold(0x6354,4,0x42B40000); c.drive(6000); yield n,c,None
    for n,s in(('idle warm',None),('idle 20 C',20.)):
        c=I.Idle('20.19e',900.,start=s); c.run(6000); yield n,c,lambda c,ms,each:c.run(ms,each)
def hits(jobs,ms=500,group=8):
    o={}; order=[n for n,_,_ in PT]
    for n,c,st in PT:
        for a,d in D.compare(c,jobs,ms,group=group,step=st).items(): o.setdefault(a,{})[n]=d
    return o
PT=[]
def text(h): return ' ; '.join(n+': '+', '.join('%s %s'%(k,v if isinstance(v,str) else '%+g'%v) for k,v in d.items()) for n,d in h.items())
if __name__=='__main__':
    import json,re
    rom=M.ROMS['20.19e']; J={}; zero=0
    for a in undefined():
        ch=raised(rom,a)
        if ch is None: zero+=1
        else: J[a]=poke(ch)
    print(len(J),'tables tried,',zero,'left out (zeros)'); PT[:]=list(points()); h=hits(J); print(len(h),'move an output within half a second')
    who={}
    for l in open(os.path.join(H,'..','..','docs','undefined-tables.md')):
        m=re.match(r'\| `0x(\w{6})`',l)
        if m: who.setdefault(int(m[1],16),' | '.join(x.strip() for x in l.split('|')[2:7]))
    F=json.load(open(os.path.join(H,'..','..','disassembly/maps/function_census.json')))['functions']; L={r['address']:r['name'] for r in json.load(open(os.path.join(H,'..','..','disassembly/maps/decoded_labels.json')))['records']}
    for a in h:
        v=T.read_table(rom,a)['values']; v=[x for r in v for x in(r if isinstance(r,list) else [r])]; r=[x['entry'] for x in F if '0x%06X'%a in x['descriptors']]
        who.setdefault(a,'%d values %.4g to %.4g | read by %s'%(len(v),min(v),max(v),', '.join('%s %s'%(e,L.get(e,'')) for e in r)))
    for a in sorted(h): print('  0x%06X %s\n       %s'%(a,who.get(a,'(not in undefined-tables.md)')[:200],text(h[a])))
