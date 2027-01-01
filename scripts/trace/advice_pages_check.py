#!/usr/bin/env python3
"""Row 393: numbers written in docs/injector-rescale.md, docs/findings-for-the-tune.md and docs/full-pedal-limits.md against the bytes of 20.19e (and stock where the page says so).
With a file name: also compares the 60 rows of full-pedal-limits.md with a fresh output of emu_full_pedal_limits.py."""
import os,re,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); R=os.path.join(H,'..','..'); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M
D=defs.load(); E,C,ST=(M.ROMS[k] for k in('20.19e','20.19c','stock')); BY={t.address:t for t in D.tables}
f=lambda r,a:struct.unpack_from('>f',r,a)[0]; flat=lambda v:[y for x in v for y in flat(x)] if isinstance(v,(list,tuple)) else [v]
doc={n:open(os.path.join(R,'docs',n+'.md')).read() for n in('injector-rescale','findings-for-the-tune','full-pedal-limits')}; ok=[]
def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
if __name__=='__main__':
    s=doc['injector-rescale']; s=s[s.index('## 2. Scale'):s.index('## 3. ')]; bad=[]; n=0
    for a,name,now in re.findall(r'\| `0x([0-9A-F]+)` \| ([^|]+)\| ([^|]+)\|',s):
        v=flat(BY[int(a,16)].read(E)); q=[float(x) for x in re.findall(r'\d+\.?\d*',now.split('(')[0])]; w=[v[0],v[-1]][:len(q)] if len(q)<3 else v; n+=1
        if int(a,16)==0xCC4A4: w=[f(E,0xCC4A4)*.001]                                         # the editor shows four times the number the program uses (item 509); the page gives the real one first
        if any(abs(x-y)>.011 for x,y in zip(q,w)): bad.append((a,name.strip(),q,w))
    say('P0',n==12 and not bad,'%d rows of section 2 agree with 20.19e %s'%(n,bad or ''))
    fl=((0xCBE0C,4916),(0xCC174,756),(0xCC400,600),(0xCBE08,300),(0xD6028,9.42),(0xC14D0,9.025),(0x0CC518,1260),(0xCC07C,40),(0x14004,80),(0xCC500,6700),(0xCC504,6680)); b=[(hex(a),f(E,a),v) for a,v in fl if abs(f(E,a)-v)>.006]
    say('P1',not b and E[0xCBC0D]==63 and f(ST,0xCC07C)==50,'single numbers named in the pages are what 20.19e holds %s'%(b or ''))
    say('P2',all(E[a:a+289]==ST[a:a+289] for a in(0xD07E8,0xD0994,0xD0B40,0xD0CEC)) and len({E[0xD106C+10*i:0xD106C+10*i+10] for i in range(3)})==1,'per-injector tables are stock, the three dead time rows are equal')
    g=lambda p:round(p/51.715-14.6,1); say('P3',g(f(E,0xCC518))==9.8 or abs(f(E,0xCC518)/51.715-14.7-9.67)<.03,'fuel back after a rev cut under 9.67 psi')
    lim=max(flat(BY[0xD2560].read(E))); print('   highest boost limit %.2f psi absolute, %.1f of boost at 14.7'%(lim,lim-14.7)); say('P4',abs(lim-14.7-25.6)<.2 or abs(lim-14.6-25.6)<.2,'boost limit 25.6 psi')
    if len(sys.argv)>1:
        rows=lambda t:[l.strip() for l in t.splitlines() if re.match(r'\s*\| \d{4} ',l)]; a,b=rows(doc['full-pedal-limits']),rows(open(sys.argv[1]).read()); say('P5',len(a)==60 and a==b,'%d of %d rows of full-pedal-limits.md come out the same today'%(sum(x==y for x,y in zip(a,b)),len(a)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
