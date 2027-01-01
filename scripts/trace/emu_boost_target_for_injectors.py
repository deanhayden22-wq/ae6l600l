#!/usr/bin/env python3
"""Row 338: 20.19e as it is and a copy in memory with "Target Boost" held to 17 / 14 / 13.5 psi at 5600 / 6000 / 6400 rpm, full pedal in 3rd from 3000 to 6400 rpm in the whole program with the answering turbo of item 478.
Is the falling target followed, and is boost under what the injectors can feed (item 519)?  Nothing in rom/ is changed."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,rom_checksum
CAP={5600:17.,6000:14.,6400:13.5}
def capped(name,cap):
    r=bytearray(M.ROMS[name]); t=defs.load().get('Target Boost_'); v=t.read(r); X,Y=[list(a.read(r)) for a in t.axes]; w=t.byte_length//t.n_cells; raw=lambda a:int.from_bytes(r[a:a+w],'big'); A=lambda i,j:t.address+w*(i*len(X)+j)
    p=[(raw(A(i,j)),v[i][j]) for i in(0,12) for j in(0,10)]; k=(p[-1][1]-p[0][1])/(p[-1][0]-p[0][0]); b=p[0][1]-k*p[0][0]
    for i,rpm in enumerate(Y):
        for j in range(len(X)):
            if rpm in cap and v[i][j]>cap[rpm]: r[A(i,j):A(i,j)+w]=round((cap[rpm]-b)/k).to_bytes(w,'big')
    return bytes(rom_checksum.fix(r))
M.ROMS['held']=capped('20.19e',CAP); M.ROMS['lower']=capped('20.19e',{5200:17.,5600:15.5,6000:12.8,6400:12.8})
import emu_boost_loop_whole_program as B
FEED={50:[(5200,21.1),(5600,17.3),(6000,13.8),(6400,13.6)],80:[(5200,23.1),(5600,19.2),(6000,15.5),(6400,15.3)]}
if __name__=='__main__':
    K=[(n,3,3000,6400,7400,14.4,*t,1) for n in('20.19e','held','lower') for t in B.TURBOS]
    with Pool(8) as p: R=p.map(B.run,K,1)
    G=lambda L,rpm:next(x for x in L if x[1]>=rpm); C={}
    print('rom, turbo (stronger psi, psi per %, lag s) | boost / target / duty at 5200, 5600, 6000, 6400 rpm and 1 s later | most over the target after 5200 rpm | most over what the injectors feed at 50 F, 80 F | codes')
    for k,r,L in R:
        q=[x for x in L if x[1]>=5200]; f=[max(x[2]-B.at(FEED[F],x[1]) for x in q) for F in(50,80)]; C[k[0],k[6:9]]=(max(x[2]-x[3] for x in q),*f,r['codes'],L[-1][2]-L[-1][3],r['bad'])
        print('  ',k[0],k[6:9],'|',*['%.1f/%.1f/%.0f'%(x[2],x[3],x[4]) for x in[G(L,z) for z in(5200,5600,6000,6400)]+[L[-1]]],'| %.1f | %.1f %.1f |'%(C[k[0],k[6:9]][:3]),r['codes'])
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    V=lambda n,i:[round(x[i],1) for (m,_),x in C.items() if m==n]
    say('H0',not any(x[5] for x in C.values()) and not any(x[3] for x in C.values()),'every function ran, no code')
    say('H1',max(V('held',0)+V('lower',0))<2,'the falling target is followed, at most %s psi over it on the way down'%max(V('held',0)+V('lower',0)))
    say('H2',min(V('20.19e',2))>1.5,'20.19e as it is: %s to %s psi over what the injectors feed at 80 F, %s to %s at 50 F'%(min(V('20.19e',2)),max(V('20.19e',2)),min(V('20.19e',1)),max(V('20.19e',1))))
    say('H3',max(V('held',2))<.7 and min(V('held',1))>1,'held to 17 / 14 / 13.5: right at 80 F, still %s to %s over at 50 F'%(min(V('held',1)),max(V('held',1))))
    say('H4',max(V('lower',1))<1.3 and max(V('lower',2))<0,'held to 17 / 15.5 / 12.8 / 12.8 from 5200: %s to %s over at 50 F, under it at 80 F'%(min(V('lower',1)),max(V('lower',1))))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
