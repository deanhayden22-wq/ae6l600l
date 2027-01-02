#!/usr/bin/env python3
"""Row 531: the stored code and the mark of P2257 when the kept memory is lost (battery off) or the power fails before the key-off routine is done.  Real key-on check, clear and key-off functions (class Car of emu_code_storing.py).
Lost memory is played with zeros, with FF and with three sets of chance values in 0xFFFF3400..3DFF.   battery_off_codes.py"""
import os,random,sys
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..')); sys.path[:0]=['scripts/trace','scripts']
from emu_code_storing import *
import kept_mark_ways_out as K
def check(c): c.e.call(0x9E218,max_steps=10**9); return c.e.R[0]&255
def fresh():
    c=Car(); call(c.e,0x9E754); c.start(); c.test('P2257',True); c.end(); return c
if __name__=='__main__':
    print('kept memory after the battery was off | key-on check finds damage | then, after the clear that follows (0x09E754): mark, stored')
    for n,g in(('untouched',None),('all 00',lambda:0),('all FF',lambda:255),*[('chance values %d'%i,random.Random(i).randrange) for i in(1,2,3)]):
        c=fresh()
        if g:
            for a in range(0x3400,0x3E00): c.e.write(A(a),1,g(256) if 'chance' in n else g())
        d=check(c)
        if d: call(c.e,0x9E754)
        print(n,'|','yes' if d else 'no','|',K.mark(c,'P2257'),'S' in c.bits('P2257'))
