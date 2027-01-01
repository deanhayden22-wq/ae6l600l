#!/usr/bin/env python3
"""Row 350: 2 degrees less timing at load 2.13 and more, 2600 to 4400 rpm, in copies of 20.19e in memory, four ways:
  base      = Base Timing Primary and its Reference twin, Non-Cruise and Cruise
  primary   = Base Timing Primary alone, Non-Cruise and Cruise
  non-cruise= Primary and twin, Non-Cruise only
  advance   = Knock Correction Advance Max, Non-Cruise and Cruise
What changes at the edited cells and beside them, and does knock learning still work there?"""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_knock_whole_program as E,rom_checksum
M=E.M; D=defs.load()
def edit(names,by=2.,lo=2.1,rl=2600,rh=4400):
    r=bytearray(M.ROMS['20.19e']); n=0
    for nm in names:
        t=D.get(nm); X,Y=[list(a.read(M.ROMS['20.19e'])) for a in t.axes]; v=t.read(M.ROMS['20.19e']); k=(v[0][1]-v[0][-1])/max(1,r[t.address+1]-r[t.address+len(X)-1]) if 0 else None
        raw=[[r[t.address+j*len(X)+i] for i in range(len(X))] for j in range(len(Y))]; pts=[(raw[j][i],v[j][i]) for j in range(len(Y)) for i in range(len(X))]; a=min(pts); b=max(pts); step=(b[1]-a[1])/(b[0]-a[0])
        for j,y in enumerate(Y):
            for i,x in enumerate(X):
                if rl-1<=y<=rh+1 and x>=lo: r[t.address+j*len(X)+i]=max(0,raw[j][i]-round(by/step)); n+=1
    return bytes(rom_checksum.fix(r)),n
P='Base Timing Primary ';T='Base Timing Reference ';KA='Knock Correction Advance Max '
EDIT={'base':[P+'Non-Cruise',P+'Cruise',T+'Non-Cruise (AVCS related)',T+'Cruise (AVCS related)'],'primary':[P+'Non-Cruise',P+'Cruise'],'non-cruise':[P+'Non-Cruise',T+'Non-Cruise (AVCS related)'],'advance':[KA+'Non-Cruise',KA+'Cruise']}
CELLS={}
for k,n in EDIT.items(): M.ROMS[k],CELLS[k]=edit(n)
for b in(1.,1.4,1.8): M.ROMS['advance -%.1f'%b],_=edit(EDIT['advance'],b)
M.ROMS.setdefault('as is',M.ROMS['20.19e']); KIND=('as is',)+tuple(EDIT)
RP=(2200,2600,3000,3400,3800,4400,4800); LD=(1.2,1.6,1.9,2.2,2.6,3.0)
def steady(k):
    n,r,l=k; c=E.Knock(n,r,l); c.drive(4500); v=[]; c.drive(200,lambda a,t:v.append(a.f(0x7E90))); return k,sum(v)/len(v),c.f(0x9244),c.f(0x5C98),c.f(0x7310),c.f(0x8558),c.b(0x8277),c.b(0x90A8),dict(c.e.bad)
def knocks(k):
    n,count,fine=k; c=E.Knock(n,3500,2.4); c.drive(5000); a=c.f(0x7E90)
    if fine: c.e.put(0x3244,1,c.b(0x3244)|1); c.drive(100)
    c.hits(count); E.follow(c,2500); b=c.terms(); return k,round(a,1),b,round(c.f(0x7E90),1),c.grid(),round(c.f(0x8258),2)
def job(j): return j[0](j[1])
if __name__=='__main__':
    with Pool(9) as p: Z=p.map(job,[(steady,(n,r,l)) for n in KIND for r in RP for l in LD]+[(knocks,(n,c,f)) for n in KIND+('advance -1.0','advance -1.4','advance -1.8') for c in(1,30) for f in((0,1) if n.startswith('adv') else (1,))],1)
    A={z[0]:z[1:] for z in Z if len(z)>6 and len(z[0])==3 and z[0][2] in LD and z[0][1] in RP}; N={z[0]:z[1:] for z in Z if z[0] not in A}
    print('cells changed:',CELLS); print('timing as is, then the change with each edit; load',LD)
    for n in KIND:
        print('  ',n)
        for r in RP: print('     %d'%r,' '.join('%6.1f'%(A[n,r,l][0]-(A['as is',r,l][0] if n!='as is' else 0)) for l in LD))
    d=lambda n,j:max(abs(A[n,r,l][j]-A['as is',r,l][j]) for r in RP for l in LD)
    print('largest change of cam target, duty, mixture, torque request, and may IAM be learned [8277] somewhere else:',{n:[round(d(n,j),3) for j in(1,2,3,4,5)] for n in EDIT})
    print('3500 rpm, load 2.4 (last number of the case: 1 = the ECU is in fine learning, bit 0 of [3244], 0 = it still has to confirm IAM): timing before | FBKC, FLKC, IAM 2.5 s after 1 knock / 30 knocks in a row | timing then | learned cells | knock advance there [8258]')
    for k,v in N.items(): print('  ',*k,'|',*v)
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('T0',not any(z[7] for z in A.values()),'every function ran')
    say('T1',all(abs(A[n,r,l][0]-A['as is',r,l][0]+(2.1 if 2600<=r<=4400 and l>2.1 else 0))<.1 for n in EDIT for r in RP for l in LD),'all four take 2.1 degrees off at load 2.2 and more, 2600 to 4400 rpm, and nothing at the neighbours')
    say('T2',all(d(n,j)<.01 for n in EDIT for j in(1,2,3,4)),'cam target, duty, mixture and torque request do not move')
    say('T3',all(N[n,30,1][1][2]==0 and N[n,1,1][1][1]<0 for n in('as is','base','primary','non-cruise')),'base timing edits: one knock is learned, thirty in a row bring IAM to 0, as before')
    say('T4',all(N['advance',30,f][1][2]==1 for f in(0,1)) and N['advance',30,1][1][1]<-10 and N['advance',30,0][1][1]==0 and N['advance',30,0][1][0]<-5,'knock advance 2 degrees lower: IAM stays 1.0 after thirty knocks in both modes; the grid learns only in fine mode, before that only FBKC answers')
    say('T5',all((v[1][2]==1)==(v[4]<3.8) for k,v in N.items() if k[1]==30),'the border is 3.8 degrees of knock advance: %s'%{k[0]:v[4] for k,v in N.items() if k[1]==30 and k[2] and 'advance' in k[0]})
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
