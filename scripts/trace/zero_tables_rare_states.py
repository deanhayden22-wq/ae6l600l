#!/usr/bin/env python3
"""Row 539: the 123 all-zero tables of row 524 (zero_tables_filled.py), filled in the same way, now in the rare states of row 476 (emu_tables_rare_states.py): IAM 0.4 / 0.6, learned knock cells -3, a lost sensor, pressure over its limit, launch control, neutral and clutch moves, hot coolant, cranking, hot intake air, a start at -10 C.
zero_tables_rare_states.py STATE   prints what moves in that state"""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','mapping')]
import zero_tables_filled as Z,emu_tables_rare_states as R
U=Z.U
if __name__=='__main__':
    rom=U.M.ROMS['20.19e']; J={}
    for a in(a for a in U.undefined() if U.raised(rom,a) is None):
        for s in(.25,-.05):
            t=Z.T.read_table(rom,a)
            if s<0 and t['typecode'] in(4,8) and not t['bias']: continue
            try: J['%06X %g'%(a,s)]=U.poke(Z.filled(rom,a,s)[0])
            except Exception: pass
    w=sys.argv[1]
    for n,c,go,ms in R.NEW[w]():
        h=U.D.compare(c,J,min(ms,3000),group=8,step=go) if go else U.D.compare(c,J,min(ms,3000),group=8); k=sorted(x for x in h if h[x])
        print('%s: %d tries, %d tables move an output'%(n,len(J),len({x[:6] for x in k})),flush=True)
        for x in k: print('   ',x,'|',', '.join('%s %s'%(a,b if isinstance(b,str) else '%+g'%b) for a,b in h[x].items()),flush=True)
