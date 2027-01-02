#!/usr/bin/env python3
"""Row 523: every way a mark "test failed" ([3836 + 2 x slot]) can go, drive by drive, with the real key-on, report, key-off and lamp functions (class Car of emu_code_storing.py), for P2257 and the other codes of item 712.
Plan letters: b test fails, g test passes, - test gives no answer.  P2257 gives none while its mark is set (item 712).   kept_mark_ways_out.py"""
import os,sys
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..')); sys.path[:0]=['scripts/trace','scripts']
from emu_code_storing import *
def mark(c,q): r=C[0x9A834+20*IDX[q]:][:20]; return bool(c.e.read(A(0x3836+2*r[2]),1)&r[3])
def see(q,plan):
    c=Car(); o=[]
    for d,w in enumerate(plan,1):
        r=c.drive(q,w); o.append((mark(c,q),'S' in r[1],'*' in r[0]))
    return c,o
last=lambda o,i: max([d for d,x in enumerate(o,1) if x[i]],default=0)
if __name__=='__main__':
    print('code: plan | last drive with the mark set at its end, with the code stored, with the lamp on')
    for q in('P2257','P0245','P0116','P0125','P0111','P0068','P0101'):
        if q not in IDX: print(q,'is switched off in this file'); continue
        n='bb' if C[0x9A834+20*IDX[q]+7]==2 else 'b'
        for w,t in(('-','no answer in 60 good drives'),('g','test passes in every drive')):
            o=see(q,n+w*60)[1]; print('%s: fails in %d drive(s), then %s | %d, %d, %d'%(q,len(n),t,last(o,0),last(o,1),last(o,2)))
    c,o=see('P2257','bb'); print('P2257 before "clear codes": mark',mark(c,'P2257'),c.bits('P2257'),end=''); call(c.e,0x9E96C); print(' | after:',mark(c,'P2257'),c.bits('P2257'))
