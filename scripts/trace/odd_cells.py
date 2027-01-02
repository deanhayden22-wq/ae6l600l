#!/usr/bin/env python3
"""Row 492: cells that stick out from their neighbours.  For every defined table with at least 9 cells in a row or 3 x 3: distance of a cell from the straight line between its two neighbours (by axis value), in both directions, against the table's usual distance.
A cell is listed when in EVERY direction it has, it is off by more than 6 times the table's middle value of that distance and by more than 3 % of the table's range, with both sides bending the same way (a spike, not a step).
Columns: 20.19g against 20.19e and stock: is the spike new in the tune?   odd_cells.py [20.19g]"""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[os.path.join(H,'..'),H]
import defs,compare_on_engine as E
from check_tune import spikes
D=defs.load(); STOCK=os.path.join(H,'..','..','rom','ae5l600l.bin')
if __name__=='__main__':
    g=sys.argv[1] if len(sys.argv)>1 else '20.19g'; F={k:E.rom(k) for k in(g,'20.19e')}; F['stock']=E.rom(STOCK)
    n=0
    for t in D.tables:
        if not t.address or t.n_cells<9: continue
        try: s={k:spikes(t,r) for k,r in F.items()}
        except Exception as e: continue
        n+=1
        for c in s[g]:
            v,nb,x,y,rng=s[g][c]; print('%-4s %-62s x %s y %s: %.3g between %s'%('NEW' if c not in s['stock'] else 'old',t.name[:62],round(x,2),round(y,2),v,', '.join('%.3g'%q for q in nb)),'' if c in s['20.19e'] else '(not in 20.19e)')
    print(n,'tables looked at')
