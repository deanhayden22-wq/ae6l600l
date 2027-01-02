#!/usr/bin/env python3
"""Row 493: the smallest change each defined table can store, in the units ECUFlash shows, and how large that is against the numbers in it.   smallest_step.py [20.19e]"""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[os.path.join(H,'..'),H]
import defs,compare_on_engine as E
FM={'uint8':('>B',1),'int8':('>b',1),'uint16':('>H',2),'int16':('>h',2)}
def flat(v): return [x for w in v for x in flat(w)] if isinstance(v,(list,tuple)) else [v]
def step(t,r):
    """largest shown change for one raw count over the cells in use; None for float cells"""
    s=t.scaling
    if not s or s.storagetype not in FM: return None
    fm,w=FM[s.storagetype]; o=0
    for i in range(t.n_cells):
        a=t.address+i*w; b=bytearray(r); v=struct.unpack_from(fm,r,a)[0]; lim=2**(8*w)-1 if fm[1] in 'BH' else 2**(8*w-1)-1; struct.pack_into(fm,b,a,v+1 if v<lim else v-1)
        x=flat(t.read(r)); y=flat(t.read(bytes(b))); o=max(o,max(abs(p-q) for p,q in zip(x,y)))
        if i>8: break
    return o
if __name__=='__main__':
    r=E.rom(sys.argv[1] if len(sys.argv)>1 else '20.19e'); R=[]; fl=0
    for t in defs.load().tables:
        if not t.address or not t.n_cells or 'Trouble' in (t.category or ''): continue
        try: s=step(t,r); v=flat(t.read(r))
        except Exception: continue
        if s is None: fl+=1; continue
        m=max(map(abs,v)) if v and all(isinstance(x,(int,float)) for x in v) else 0; R.append((s/m if m else 9,s,m,getattr(t.scaling,'units','') or '',t.name))
    print('%d tables hold fractions as they are (float), %d in steps'%(fl,len(R)))
    for q,s,m,u,n in sorted(R,key=lambda z:-z[0]):
        if n.split()[0] not in('(Dead)',): print('%-10s %-22s largest value %-9s  %s %s'%('%.3g'%s,u[:22],'%.4g'%m,n,'  <-- coarse: one step is %.0f %% of the largest value'%(100*q) if .02<q<9 else ''))
