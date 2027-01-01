#!/usr/bin/env python3
"""Row 373: the extra fuel for rising load, [73B4], in stock, 20.19e and 20.19e with stock's three coolant rows of "Tau Input A Rising Load Activation" (0x0CD6E6): the same five rises of manifold pressure at four coolant temperatures.
Peak of [73B4] (0.10 = 10 % of a stoichiometric pulse) and its sum over the 3 s after the rise starts, in stoichiometric-pulse seconds."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import rom_checksum,whole_car as W
from emu_knock_whole_program import volts
M=W.M; r=bytearray(M.ROMS['20.19e']); r[0xCD6E6:0xCD746]=M.ROMS['stock'][0xCD6E6:0xCD746]; M.ROMS['19e+stock rows']=bytes(rom_checksum.fix(r)); N=('stock','20.19e','19e+stock rows')
RISE={'small step':(350,450,.15,2200),'stab':(300,700,.2,2400),'big stab':(300,1000,.3,2800),'roll-in':(400,900,1.5,2800),'spool-up':(900,2000,1.2,3600)}; T=(40,60,75,90)
def go(k):
    n,w,t=k; a,b,s,rpm=RISE[w]; g=lambda p:volts('20.19e',p/760.*rpm*.0206*.9)
    st=lambda p:dict(rpm=float(rpm),pedal=1.4 if p<600 else 2.6,map=float(p),maf=g(p),speed=rpm/35.)
    c=W.Car(n,st(a),force={0x6354:90.,0x6350:float(t),0x971C:0,0x9704:0}); c.drive(42000); base=c.f(0x73B4); z=[]; cm=[]
    for i in range(300):
        c.state(st(a+(b-a)*min(1.,i/100./s))); c.drive(10); z.append(c.f(0x73B4)); cm.append(c.f(0x7310))
    return k,max(z),sum(x-base for x in z)/100,max(cm),dict(c.e.bad),c.b(0x647C)
if __name__=='__main__':
    with Pool(11) as p: R={z[0]:z[1:] for z in p.map(go,[(n,w,t) for n in N for w in RISE for t in T],1)}
    print('peak / sum over 3 s | rise (mmHg from, to, seconds, rpm), coolant C |',' | '.join(N),'| tumble valves shut')
    for w in RISE:
        for t in T: print('   %-10s %-22s %d |'%(w,RISE[w],t),' | '.join('%.3f / %.3f'%R[n,w,t][:2] for n in N),'|',R['20.19e',w,t][4])
    print('highest fuel command [7310] at 90 C, as AFR:'); [print('   %-10s'%w,' | '.join('%.1f'%(14.7/R[n,w,90][2]) for n in N)) for w in RISE]
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    q=lambda w,t,i:R['20.19e',w,t][i]/max(R['stock',w,t][i],1e-9)
    say('L0',not any(r[3] for r in R.values()),'every function ran')
    say('L1',all(abs(R['stock',w,t][0]-R['19e+stock rows',w,t][0])<.006 for w in RISE for t in T),'the three rows are the whole difference between stock and tune here')
    say('L2',all(.5<q(w,90,0)<.7 for w in list(RISE)[:3]),'warm and fast (0.3 s or less) the tune\'s peak is %s of stock\'s'%' '.join('%.0f %%'%(100*q(w,90,0)) for w in list(RISE)[:3]))
    say('L4',all(.88<q(w,t,0)<1.01 for w in list(RISE)[3:] for t in T) and all(.84<q(w,90,1)<.93 for w in list(RISE)[:3]),'slow rises keep 90 to 100 %% of the peak, and the fuel over 3 s of the fast ones is only %s of stock\'s'%' '.join('%.0f %%'%(100*q(w,90,1)) for w in list(RISE)[:3]))
    say('L3',all(q(w,40,0)>.95 for w in RISE),'at 40 C both are the same')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
