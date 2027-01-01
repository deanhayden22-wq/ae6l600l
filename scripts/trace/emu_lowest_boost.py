#!/usr/bin/env python3
"""Row 343: what a low-boost map has to look like.  Copies of 20.19e in memory with a lower "Target Boost", with and without the stock activation threshold of the correction and lower duty tables; full pedal in 3rd from 3000 to 6000 rpm, turbo model of item 478 with a floor for the wastegate spring (7 or 10 psi, assumed: no log shows it)."""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,rom_checksum,emu_boost_loop_whole_program as B
D=defs.load(); PSI=51.71493
def cut(r,name,f):
    """every cell through f, in the units of the editor"""
    t=D.get(name); w=t.byte_length//t.n_cells; v=[x for q in t.read(r) for x in q]; raw=[int.from_bytes(r[t.address+w*i:t.address+w*i+w],'big') for i in range(len(v))]; a,b=min(range(len(v)),key=lambda i:raw[i]),max(range(len(v)),key=lambda i:raw[i]); k=(v[b]-v[a])/(raw[b]-raw[a])
    for i,x in enumerate(v): y=f(x); r[t.address+w*i:t.address+w*i+w]=max(0,round(raw[a]+(y-v[a])/k)).to_bytes(w,'big')
def rom(target,th=None,duty=None):
    r=bytearray(M.ROMS['20.19e']); cut(r,'Target Boost_',lambda x:min(x,target))
    if th: struct.pack_into('>2f',r,0xC0BD4,th*PSI,(th+1)*PSI)
    if duty is not None: cut(r,'Initial Wastegate Duty_',lambda x:min(x,duty)); cut(r,'Max Wastegate Duty_',lambda x:min(x,duty+10 if duty else 0))
    return bytes(rom_checksum.fix(r))
V={'target 18 as it is':(99,),'target 14':(14,),'target 13.5':(13.5,),'target 12.5':(12.5,),'target 10':(10,),'target 10, threshold 4/5':(10,4),'target 10, threshold 4/5, start duty 45':(10,4,45),'target 10, start duty 45, limit 55':(10,None,45),'target 7, threshold 4/5, start duty 40':(7,4,40),'duty tables 0':(99,None,0)}
for n,a in V.items(): M.ROMS[n]=rom(*a)
def one(k):
    n,t,sp=k; B.SPRING=sp; B.W.M.ROMS[n]=M.ROMS[n]; got=[]; old=B.W.Car.said
    def said(c,*a): x=old(c,*a); got.extend(q for _,q in x); return x
    B.W.Car.said=said; _,r,L=B.run((n,3,3000,6000,6400,14.4,*t,1)); B.W.Car.said=old; return k,r,L,sorted(set(got))
T=((0,.55,.35),(3,.55,.35))
if __name__=='__main__':
    K=[(n,t,7.) for n in V for t in T]+[(n,T[0],10.) for n in('target 7, threshold 4/5, start duty 40','duty tables 0')]
    with Pool(10) as p: R=p.map(one,K,1)
    print('copy | turbo stronger by, spring psi | boost / target / duty at 3600, 4400, 5200, 5800 rpm and at the end | most boost | codes'); E={}
    for (n,t,sp),r,L,q in R:
        g=lambda z:next(x for x in L if x[1]>=z); E[n,t[0],sp]=(max(x[2] for x in L),L[-1],q,r['bad']); print('  %-42s | %+d %2.0f |'%(n,t[0],sp),*['%.1f/%.1f/%.0f'%(x[2],x[3],x[4]) for x in[g(3600),g(4400),g(5200),g(5800),L[-1]]],'| %.1f |'%E[n,t[0],sp][0],q)
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    a=lambda n,s=0,sp=7.:E[n,s,sp]
    say('J0',not any(x[3] for x in E.values()),'every function ran')
    say('J1',abs(a('target 13.5')[1][2]-13.5)<1.3 and a('target 10')[1][2]>16,'target 13.5 holds %.1f psi; target 10 alone gives %.1f psi'%(a('target 13.5')[1][2],a('target 10')[1][2]))
    say('J2',all(abs(a('target 10, threshold 4/5',s)[1][2]-10.3)<1.5 for s in(0,3)),'target 10 with the stock threshold 4 / 5 psi: %s at the end, %s at most'%([round(a('target 10, threshold 4/5',s)[1][2],1) for s in(0,3)],[round(a('target 10, threshold 4/5',s)[0],1) for s in(0,3)]))
    say('J3',a('duty tables 0')[0]<7.6,'duty tables at 0: the spring alone, %.1f psi with a 7 psi spring'%a('duty tables 0')[0])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
