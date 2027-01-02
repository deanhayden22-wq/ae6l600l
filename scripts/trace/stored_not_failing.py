#!/usr/bin/env python3
"""Row 507: the codes that act (item 694), set only as failing now ([AD52 + slot]), only as kept ([3836 + 2 slot]: what is left after a repair or a restart), or both.  Same program, places and comparison as every_stored_code.py.   stored_not_failing.py [workers]"""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import every_stored_code as C
D=C.D; M=C.M
def one(slot,mask,how):
    def f(c):
        if how!='kept': C.put(c,0xAD52+slot,1,c.b(0xAD52+slot)|mask)
        if how!='now': w=c.b(0x3836+2*slot)|mask; C.put(c,0x3836+2*slot,2,w<<8|w^255)
    return f
CODES='P0327 P0328 P0117 P0118 P0116 P0125 P0111 P0112 P0113 P0107 P0108 P0068 P0244 P0245 P0246 P2257 P0101 P0102 P0103 P2006 P2007 P2017 P2022 P0031 P0032 P0131 P0132 P0134 P0500 P0011 P0021 P0340 P0345 P0506 P0507'.split()
if __name__=='__main__':
    w=int(sys.argv[1]) if len(sys.argv)>1 else 4; D.OUT=M.bare; free='free' in sys.argv; A={}; R=None
    for n,st,g in C.places():
        c=C.car(n,st,g)
        if free:
            for a in(0x653C,0x6552): c.e.c.flen.__setitem__(a,0)
        R=R or C.records(c.rom); J={(C.name(cd),how):one(s,m,how) for k,(cd,s,m,on) in R.items() if on and C.name(cd) in CODES for how in('now','kept','both')}
        for k,d in D.compare(c,J,3000,workers=w,group=6).items(): A.setdefault(k,{})[n]=d
        print(n,'done',flush=True)
    for q in CODES:
        t={h:A.get((q,h),{}) for h in('now','kept','both')}
        v='no effect in any way' if not any(t.values()) else 'same in all three' if t['now']==t['kept']==t['both'] else 'only as kept' if not t['now'] and t['kept']==t['both'] else 'only while failing' if not t['kept'] and t['now']==t['both'] else 'mixed'
        print('%-6s %s'%(q,v))
        if v=='mixed':
            for h,d in t.items(): print('       %-5s %s'%(h,{p:{a:(x if isinstance(x,str) else round(x,2)) for a,x in e.items()} for p,e in d.items()}))
