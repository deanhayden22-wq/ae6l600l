#!/usr/bin/env python3
"""Row 322: the stock tip-in start value and pulse count in copies of 20.19e in memory: the 2nd-gear swings of item 501 and logged throttle stabs (item 495).  Nothing in rom/ is changed.  About 5 minutes; reads the logs named in throttle_stabs_in_logs.py."""
import os,statistics as st,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,rom_checksum,log_replay as LR,throttle_stabs_in_logs as TS
START=((0xCC4A4,4),); COUNT=((0xCD165,16),(0xCD175,16))      # "Minimum Tip-in Enrichment Activation"; "Tip-in Enrichment Disable Applied Counter Threshold A / B"
AMOUNT=((0xCED74,72),(0xCEDBC,36),(0xCD0D8,64),(0xCD118,16),(0xCD128,36),(0xCD14C,9))      # axis and values of "Throttle Tip-in Enrichment B" and of its rpm and boost-error compensation
def copy(*parts):
    r=bytearray(M.ROMS['20.19e']); s=M.ROMS['stock']
    for p in parts:
        for a,n in p: r[a:a+n]=s[a:a+n]
    return bytes(rom_checksum.fix(r))
N=('20.19e','stock start','stock start and count','stock amount','stock start and amount','all three stock'); M.ROMS.update({N[1]:copy(START),N[2]:copy(START,COUNT),N[3]:copy(AMOUNT),N[4]:copy(START,AMOUNT),N[5]:copy(START,COUNT,AMOUNT)})
import emu_logged_stutter as L
from emu_throttle_stabs import rows
def swing(k): return L.go((k[0],2400.,0.,k[1],5.))
def stab(k):
    n,(name,R,at)=k; tip=[]; last=[0]; r=None
    for row,x,r in LR.replay('20.19e',R,trims=True,rom=M.ROMS[n]):
        e=r.e
        if not hasattr(e,'plain_run'):
            e.plain_run=e.run
            def run(*a,_e=e,**kw):
                q=_e.plain_run(*a,**kw); c=_e.b(0x7C5C)
                if c>last[0]: tip.append((row['time']-at,_e.f(0x7C3C)/1000))
                last[0]=c; return q
            e.run=run
    w=[x for t,x in tip if -.1<=t<1.2]; return n,len(w),sum(w),dict(r.e.bad)
if __name__=='__main__':
    A=(.9,1.3,1.7,2.); E=[rows(k) for k in TS.E[::max(1,len(TS.E)//16)]]
    with Pool(int(os.environ.get('P','10'))) as p: X=p.map_async(swing,[(n,a) for n in N for a in A],1); Y=p.map_async(stab,[(n,e) for n in N for e in E],1); X,Y=X.get(),Y.get()
    W={(k[0],k[3]):t for k,_,t,_ in X}; B={n:[y for y in Y if y[0]==n] for n in N}; ok=[]
    print('version | tip-in pulses in 6 s of a 5 Hz pedal swing of +-',*A,'% |',len(E),'logged stabs: with pulses, pulses, ms in the middle')
    for n in N: print('  %-22s'%n,'|',*[W[n,a] for a in A],'|',sum(y[1]>0 for y in B[n]),sum(y[1] for y in B[n]),'%.2f'%st.median(y[2] for y in B[n]))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    a,b,c,d,f,g=N; n=lambda v:sum(y[1]>0 for y in B[v]); k=lambda v:sum(y[1] for y in B[v])
    say('P0',not any(x[3] for x in X) and not any(y[3] for y in Y),'every function ran')
    say('P1',W[a,1.3]>40 and W[b,1.3]==W[a,1.3],'the stock start value alone changes nothing: %d pulses in a swing of 1.3 %% either way'%W[b,1.3])
    say('P2',W[f,1.3]<.1*W[a,1.3] and W[d,1.3]==W[a,1.3],'only start value and amount together calm the swing: %d pulses at 1.3 %%; amount alone %d'%(W[f,1.3],W[d,1.3]))
    say('P3',k(c)<k(b),'the stock count takes pulses off real stabs: %d against %d'%(k(c),k(b)))
    say('P4',n(f)<=n(a),'stabs that get pulses: '+str({v:n(v) for v in N}))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
