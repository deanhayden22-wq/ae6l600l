#!/usr/bin/env python3
"""Row 404: does scripts/check_tune.py notice a 20.19f that was only half built?  Each of the slips below is made in a copy of the staged 20.19f (item 580).  Nothing in rom/ is changed."""
import glob,os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_staged_19f as F,check_tune as C,rom_checksum
E,G,O=F.E,F.F,F.OLD; fix=lambda r:bytes(rom_checksum.fix(r))
def back(r,a,n,src=E): r=bytearray(r); r[a:a+n]=src[a:a+n]; return fix(r)
def size(a): return F.BY[a].byte_length
def old_base():
    """the same edits typed into the 20.19e of 22 November"""
    r=bytearray(O)
    for i in range(0xFFB00):
        if G[i]!=E[i]: r[i]=G[i]
    return fix(r)
def refs():
    r=G
    for a in F.BASE:
        if 'Reference' in F.BY[a].name: r=back(r,a,size(a))
    return r
def gear(tabs):
    r=bytearray(G)
    for a in tabs: struct.pack_into('>f',r,a,96560.6/7700)
    return fix(r)
CASE=[('20.19f as staged',G,set())]+[('timing map %s forgotten'%F.BY[a].name.replace('Base Timing ',''),back(G,a,size(a)),{'fourmaps'}) for a in F.BASE]+[('only the two Primary maps edited',refs(),{'fourmaps'})]+[('cam map %s forgotten'%('Cruise' if a==F.CAM[0] else 'Non-Cruise'),back(G,a,size(a)),{'twocams'}) for a in F.CAM]+[('built on 20.19e of 22 November',old_base(),{'oldbase'}),('gear thresholds: only A',gear([0xC3474]),{'gears'}),('gear thresholds: all three',gear([0xC3474,0xC3488,0xC349C]),set()),('checksum not redone',G[:0xC1150]+b'\x12'+G[0xC1151:],{'checksum'})]
if __name__=='__main__':
    ok=[]; base={k for _,k,_ in C.check(E,E)}; print('20.19e against itself says:',sorted(base))
    for n,r,want in CASE:
        q=C.check(r,E); extra={k for _,k,_ in q}-base; good=want is None or (extra>=want if 'checksum' in(want or ()) else extra==want); ok.append(good); print('PASS' if good else 'FAIL',n,'| new lines:',sorted(extra) or 'none'); [print('      ',l,t[:230]) for l,k,t in q if k in extra]
    print('every rev in rom/ against the one before it, new lines only:'); L=[os.path.join(H,'..','..','rom','AE5L600L 20g rev 20.%s.bin'%v) for v in('15','16','17','17a','18','18a','19','19a','19b','19c','19d','19e')]
    for a,b in zip(L,L[1:]): q={k for _,k,_ in C.check(open(b,'rb').read(),open(a,'rb').read())}&{'fourmaps','twocams','gears','oldbase'}; print('  ',os.path.basename(b)[17:-4],sorted(q) or '-')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
