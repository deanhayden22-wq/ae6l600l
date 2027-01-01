#!/usr/bin/env python3
"""Row 344: the two stutter edits of items 509 and 510 alone and together in copies of 20.19e in memory: stock tip-in start value + amount, and the straight pedal line at 1600 to 2800 rpm.
Pedal swings of several sizes and speeds, and logged throttle stabs (raw logs, not in the repo).  Nothing in rom/ is changed."""
import os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_stock_tip_in as T, emu_pedal_map_rocking as P
M=T.M; L=T.L
def both():
    r=bytearray(M.ROMS['straight line']); s=M.ROMS['stock']
    for p in (T.START,T.AMOUNT):
        for a,n in p: r[a:a+n]=s[a:a+n]
    return bytes(T.rom_checksum.fix(r))
M.ROMS['both']=both(); N=('20.19e','stock start and amount','straight line','both'); SW=((1.3,5.),(2.,5.),(3.,5.),(4.,5.),(3.,3.),(3.,7.))
def swing(k): return L.go((k[0],2400.,0.,*k[1]))
if __name__=='__main__':
    E=[T.rows(k) for k in T.TS.E[::max(1,len(T.TS.E)//12)]][:14]
    with Pool(12) as p: X=p.map_async(swing,[(n,s) for s in SW for n in N],1); Y=p.map_async(T.stab,[(n,e) for e in E for n in N],1); X,Y=X.get(),Y.get()
    W={(k[0],k[3],k[4]):(t,r) for k,r,t,_ in X}; B={n:[y for y in Y if y[0]==n] for n in N}; ok=[]
    print('version | tip-in pulses in 6 s of a pedal swing of',*['+-%.1f %% at %.0f Hz'%s for s in SW],'|',len(E),'logged stabs: with pulses, pulses, ms in the middle, most ms | swing of the torque request at +-1.3, 3.0 % 5 Hz')
    for n in N: print('  %-22s |'%n,*['%4d'%W[n,*s][0] for s in SW],'|',sum(y[1]>0 for y in B[n]),sum(y[1] for y in B[n]),'%.2f %.2f'%(st.median(y[2] for y in B[n]),max(y[2] for y in B[n])),'|',*['%.0f'%W[n,a,5.][1]['torque request'][1] for a in(1.3,3.)])
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    tot={n:sum(W[n,*s][0] for s in SW) for n in N}; hit={n:sum(y[1]>0 for y in B[n]) for n in N}; ms={n:sum(y[2] for y in B[n]) for n in N}
    say('Q0',not any(x[3] for x in X) and not any(y[3] for y in Y),'every function ran')
    say('Q1',tot['both']<=min(tot[n] for n in N),'pulses in all swings: %s'%tot)
    say('Q2',hit['both']>=hit['stock start and amount']-1 and abs(ms['both']-ms['stock start and amount'])<.25*ms['20.19e'],'logged stabs with pulses %s; ms in all of them %s'%(hit,{n:round(v,1) for n,v in ms.items()}))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
