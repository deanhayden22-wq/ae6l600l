#!/usr/bin/env python3
"""Row 336: how long timing stays low after heard knock in the whole 20.19e program, with "Feedback Correction Negative Advance Delay" at 125, 70 and 35 (copies in memory), and what a shorter count costs when the knock is real.
Real knock is modelled: the engine knocks whenever less than NEED degrees are taken off (checked once per engine cycle)."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum
for n in(125,70,35):
    r=bytearray(M.ROMS['20.19e']); struct.pack_into('>H',r,0xD29DE,n); M.ROMS['d%d'%n]=bytes(rom_checksum.fix(r))
import emu_knock_whole_program as E
def false(k):
    n,load,hits,gap=k; c=E.Knock('d%d'%n,2600,load); c.drive(5000); t=c.f(0x7E90); c.hits(hits,gap); o=E.follow(c,min(26000,1000+n*8*4*hits+1500)); low=min(x[1] for x in o); return k,low,next((x[0] for x in o if x[1]==0 and x[0]>50),None)
def real(k):
    n,load,need=k; c=E.Knock('d%d'%n,2600,load); c.drive(5000); N=[0]; seen=[-1]
    class S(set):
        def __contains__(s,h):
            if h%4 or h==seen[0]: return False
            if -c.f(0x81F0)-c.f(0x828C)<need-.01: N[0]+=1; seen[0]=h; return True
            return False
    c.knock=S(); off=[]
    c.drive(20000,lambda cc,t: off.append(-cc.f(0x81F0)-cc.f(0x828C))); return k,N[0],round(sum(off)/len(off),2),round(c.f(0x3234),2)
if __name__=='__main__':
    with Pool(9) as p:
        a=p.map_async(false,[(n,1.1,h,4) for n in(125,70,35) for h in(1,2,6)],1); b=p.map_async(real,[(n,1.1,x) for n in(125,70,35) for x in(1.,3.)],1); A,B=a.get(),b.get()
    print('false knock, 2600 rpm, load 1.1: count, knocks | deepest FBKC | back at 0 after s'); [print('  ',k[0],k[2],'| %.2f | %.2f'%(l,t/1000 if t else -1)) for k,l,t in A]
    print('real knock for 20 s: count, degrees the engine needs | knocks heard | taken off on average | IAM'); [print('  ',k[0],k[2],'|',*x) for k,*x in B]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    F={(k[0],k[2]):t/1000 for k,l,t in A if t}; Q={(k[0],k[2]):x for k,*x in B}
    say('N1',len(F)==9 and all(abs(F[n,h]-n*.008*4*h)<.45 for n,h in F),'time low = knocks x 4 x count x 8 ms: one knock 4.0 s at 125, 2.3 s at 70, 1.2 s at 35')
    say('N2',all(Q[35,x][0]>1.6*Q[70,x][0] and Q[125,x][0]<.7*Q[70,x][0] for x in(1.,3.)),'with real knock half the count means nearly twice as many knocks')
    say('N3',all(abs(Q[35,x][1]-Q[125,x][1])<.1 for x in(1.,3.)),'and the average timing taken off is the same')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
