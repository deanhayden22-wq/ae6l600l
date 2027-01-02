#!/usr/bin/env python3
"""Row 572: which stored code silences which test.  The 111 lists at 0x0AA3E4 (pointer to record numbers ended by 0xC3; the second word is the list's own number + 1, not a length), who asks for each list (constant r4 before the call of 0x0582D2).   code_hides_test.py"""
import json,os,re,sys,collections
H=os.path.dirname(os.path.abspath(__file__)); R0=os.path.join(H,'../..'); sys.path[:0]=[os.path.join(H,'..')]
R={n:open(os.path.join(R0,'rom',f),'rb').read() for n,f in(('stock','ae5l600l.bin'),('20.19e','AE5L600L 20g rev 20.19e.bin'))}
def code(r,x): return 'P%04X'%int.from_bytes(r[0x9A834+20*x+4:0x9A834+20*x+6],'big')
def lists(r):
    o={}
    for m in range(111):
        p=int.from_bytes(r[0xAA3E4+8*m:0xAA3E8+8*m],'big'); o[m]=[]
        while r[p]!=0xC3: o[m].append(r[p]); p+=1
    return o
if __name__=='__main__':
    a,b=lists(R['stock']),lists(R['20.19e']); print('lists equal in stock and 20.19e:',a==b); r=R['20.19e']
    on={x:r[0x9A770+x] for x in range(195)}
    for m,v in b.items(): print('%3d | %d entries | %s'%(m,len(v),' '.join(dict.fromkeys(code(r,x) for x in v if on[x] and code(r,x)!='P0000'))))
    import sh2e_disasm as D
    F=json.load(open(os.path.join(R0,'disassembly/maps/function_census.json')))['functions']; L={int(q['address'],16):q.get('name') for q in json.load(open(os.path.join(R0,'disassembly/maps/decoded_labels.json')))['records']}; ask=collections.defaultdict(list)
    for f in F:
        if not any(int(x,16)==0x582D2 for x in f['callees']): continue
        e,z=int(f['entry'],16),int(f['end'],16); last=None; wait=False; reg=set()
        for a in range(e,z,2):
            w=int.from_bytes(r[a:a+2],'big')
            if w>>12==0xD and int.from_bytes(r[((a+4)&~3)+(w&255)*4:][:4],'big')==0x582D2: reg.add((w>>8)&15)
            elif w>>12==0xD: reg.discard((w>>8)&15)
            if w>>8==0xE4: last=w&255
            if wait:
                wait=False
                if last is not None: ask[last].append(e)
            if w&0xF0FF==0x400B and (w>>8)&15 in reg: wait=True
    print('\nlist | functions that ask for it'); [print(m,'|',', '.join('%06X %s'%(e,L.get(e,'')) for e in dict.fromkeys(v))) for m,v in sorted(ask.items())]
    print(sum(map(len,ask.values())),'call sites,',len(ask),'different lists')
    c=collections.defaultdict(set)
    for m,v in b.items():
        for x in v:
            if on[x]: c[code(r,x)].add(m)
    print('\ncode (enabled in 20.19e) | number of lists it is in | lists')
    for k,v in sorted(c.items(),key=lambda q:-len(q[1])):
        if k!='P0000': print(k,'|',len(v),'|',*sorted(v))
