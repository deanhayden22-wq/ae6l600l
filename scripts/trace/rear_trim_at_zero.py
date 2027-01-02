#!/usr/bin/env python3
"""Row 566: what each reader of the slow rear trim [318C] does when it is 0 for ever, as in the tune, against a small minus value as stock can learn.
Part 1: the code that names the cell.  Part 2: 0x03A230, which sets the flag [7C18] that takes the after-start fuel away when the engine misfires.  Part 3: the front sensor test's permission 0x06665E.   rear_trim_at_zero.py"""
import json,os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import whole_car as W
F=json.load(open(os.path.join(H,'../../disassembly/maps/function_census.json')))['functions']; LAB={int(q['address'],16):q.get('name') for q in json.load(open(os.path.join(H,'../../disassembly/maps/decoded_labels.json')))['records']}
A=lambda a:0xFFFF0000|a
def call(e,a): e.R[15]=0xFFFFBF00; e.call(a)
def flag(rom,trim,learned,count,late=0):
    """one pass of 0x03A230 on a running engine -> [7C18]"""
    from sh2e_emu import Emu
    e=Emu(open(rom,'rb').read())
    for a in(0x316C,0x3174,0x317C,0x3184): e.ram_f32(A(a),learned)
    e.ram_f32(A(0x318C),trim); e.ram_u16(A(0x9FAA),count); e.ram_u16(A(0x9FA6),1000 if late else 100)
    for a in(0x65F6,0x7448,0x7C19,0x7C18): e.ram_u8(A(a),0)
    for a in(0x7C10,0x7C12,0x7C14,0x7C16): e.ram_u16(A(a),0)
    call(e,0x3A230); return e.read_u8(A(0x7C18))
if __name__=='__main__':
    print('1. named in the code of:')
    for f in F:
        if any(int(r,16)&0xFFFF==0x318C for r in f['ram']): e=int(f['entry'],16); print('   %06X %s'%(e,LAB.get(e,'')))
    R=os.path.join(H,'../../rom/'); ok=True
    print('2. 0x03A230: learned fuel, misfires counted, slow rear trim -> [7C18]')
    for n in('ae5l600l.bin','AE5L600L 20g rev 20.19e.bin'):
        for l,c,t,late,want in((-.10,18,-.01,0,1),(-.10,18,0.,0,0),(-.10,18,-.008,0,0),(-.10,17,-.01,0,0),(-.08,18,-.01,0,0),(-.10,18,-.01,1,0),(-.25,65000,0.,0,0)):
            g=flag(R+n,t,l,c,late); ok&=g==want; print('   %-28s learned %+.2f, count %5d, trim %+.3f%s -> %d'%(n,l,c,t,', after 1000 passes' if late else '',g))
    print('PASS' if ok else 'FAIL'); sys.exit(not ok)
