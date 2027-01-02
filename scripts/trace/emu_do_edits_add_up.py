#!/usr/bin/env python3
"""Row 480: the pages of items 662 and 669 give one tenth on one table at a time.  Do two edits add up, and does half or double the edit give half or double the effect?
The strongest tables per output (docs/which-table-for-which-effect.md), in hot high load, cruise and a pedal press.  Steps of 2.5, 5, 10 and 20 % of the largest value; then every pair at 10 %.  Whole program of 20.19e."""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import itertools,change_and_compare as D,emu_what_each_table_moves as P,emu_tables_without_effect_again as A,emu_undefined_tables_lever as L,emu_undefined_levers_more as E
PAIR={'base timing':('Base Timing Primary Non-Cruise','Base Timing Reference Non-Cruise (AVCS related)')}
SET={'base timing (both)':PAIR['base timing'],'coolant timing B':('Timing Compensation Imm. Non-Cruise B (ECT)',),'intake air timing A':('Timing Compensation A (IAT)',),'knock advance':('Knock Correction Advance Max Non-Cruise',),'open loop map':('Primary Open Loop Fueling (KCA Alternate Mode)',),
 'open loop coolant':('Primary Open Loop Fueling Compensation (ECT)',),'load compensation':('Engine Load Compensation Non-Cruise (MP)',),'injector scaling':('Injector Flow Scaling',),'boost target':('Target Boost_',),'initial duty':('Initial Wastegate Duty_',),'cam map':('Intake Cam Advance Angle Non-Cruise (AVCS)',),'pedal map':('Requested Torque (Accelerator Pedal) SI-DRIVE Sport',),'plate map':('Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)',)}
def step(T,names,g):
    """every cell of the named tables moved by g times the largest value; ROM sums corrected"""
    ch=[]
    for n in names:
        t=T[n]; f,lo,hi=A.FM[t.scaling.storagetype]; w=t.byte_length//t.n_cells; v=[struct.unpack_from(f,A.ROM,t.address+w*i)[0] for i in range(t.n_cells)]; m=max(map(abs,v))
        for i,x in enumerate(v):
            y=max(lo,min(hi,x+g*m)); y=y if f=='>f' else round(y)
            if struct.pack(f,x)!=struct.pack(f,y): ch.append((t.address+w*i,struct.pack(f,y)))
    return ch
if __name__=='__main__':
    T=P.tables(); assert all(n in T for v in SET.values() for n in v),[n for v in SET.values() for n in v if n not in T]; D.OUT=tuple((n,a,0.) for n,a,_ in D.OUT); S=(.025,.05,.1,.2); off=[]; non=[]
    for s in('hot','cruise','press'):
        for n,c,go,ms in P.RUN[s]():
            J={}
            for k,v in SET.items():
                for g in S: J[k,g]=L.poke(step(T,v,g)); J[k,-g]=L.poke(step(T,v,-g))
            prs=list(itertools.combinations(SET,2))
            for a,b in prs:
                for g in(.1,-.1): J[a,b,g]=L.poke(step(T,SET[a]+SET[b],g))
            R=D.compare(c,J,ms,group=1,step=go); LIM={'load':.03,'timing':.3,'mixture factor':.01,'pulse us':60.,'plate':1.,'torque request':4.,'duty':1.5,'boost target mm':10.,'cam target':.5}
            print('%s: effect of 2.5, 5, 10, 20 %% up | down'%s)
            for k in SET:
                for x,lim in LIM.items():
                    v=[R.get((k,g),{}).get(x,0.) for g in S]; w=[R.get((k,-g),{}).get(x,0.) for g in S]
                    if max(map(abs,v+w))<lim: continue
                    bent=[abs(q[3]-2*q[2])>max(lim,.15*abs(2*q[2])) or abs(q[1]-.5*q[2])>max(lim,.15*abs(.5*q[2])) for q in(v,w)]; print('   %-22s %-16s %s | %s %s'%(k,x,' '.join('%+.2f'%y for y in v),' '.join('%+.2f'%y for y in w),'NOT IN STEP' if any(bent) else '')); non+=[(s,k,x)]*any(bent)
            for a,b in prs:
                for g in(.1,-.1):
                    for x,lim in LIM.items():
                        p,q,t=(R.get(z,{}).get(x,0.) for z in((a,g),(b,g),(a,b,g)))
                        if p and q and max(abs(p),abs(q))>lim:
                            e=t-p-q; off.append((s,a,b,g,x,p,q,t,round(e,2),abs(e)>max(lim,.15*abs(p+q))))
    bad=[o for o in off if o[-1]]; print('pairs where both move the same output: %d, of them not the sum (more than 15 %% off): %d'%(len(off),len(bad)))
    for o in bad: print('   ',*o[:3],'%+d %%'%(o[3]*100),o[4],'alone',o[5],o[6],'together',o[7])
    print('not in step with the size of the edit:',len(non),non)
