#!/usr/bin/env python3
"""Row 435: the two halved steps 0xD2C9C and 0xD2CA4 of the rebuilt 20.19g.  Depth of each timing pull [805C] after a pedal press, by gear, for a slow and a quick plate, 20.19f against the rebuilt 20.19g, and each step changed alone.
Runs the ROM's own chain as emu_tipin_timing_pull.py does (that script's checks are on 20.19c).  Nothing in rom/ is changed."""
import os,struct,sys,types
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,files_19g
E=types.ModuleType('E'); E.__file__=os.path.join(H,'emu_tipin_timing_pull.py'); exec(compile(open(E.__file__).read().split('\ndef window(')[0].split('\nsame = ')[0],E.__file__,'exec'),E.__dict__)   # its machine, without its checks
files_19g.put(M.ROMS); F,G=bytes(M.ROMS['20.19f']),bytes(M.ROMS['20.19g'])
def half(a): b=bytearray(F); b[a:a+4]=struct.pack('>f',.5); return bytes(b)
def bumps(i): seg,k=divmod(i,12); return seg*40+(k*12 if k<8 else 96-(k-8)*30)
def pulls(img,gear,b,rpm=2000.,rise=1000.,n=88,shape=None):
    m=E.M(img,rpm=rpm,gear=gear); [m.go() for _ in range(3)]; o=[]; p=0.
    for i in range(n):
        m.set(released=0,rpm=rpm+(shape(i) if shape else rise*i*.008),b=b); v=m.go()
        if v<-1<=p: o.append(round(v,1))
        p=v
    return o
if __name__=='__main__':
    B={'20.19f':F,'0xD2C9C alone':half(0xD2C9C),'0xD2CA4 alone':half(0xD2CA4),'20.19g rebuilt':G}; R={}
    for w,k in(('slow plate, from 2000 rpm',dict(b=1.6,shape=bumps)),('quick plate, from 2000 rpm',dict(b=12.5,shape=bumps)),('quick plate, from 3500 rpm',dict(b=12.5,rpm=3500.,shape=lambda i:bumps(i)*2.5))):
        print(w,'| pulls in order, degrees'); [print('   %-15s'%n,' | '.join('gear %d: %s'%(g,' '.join('%.1f'%x for x in R.setdefault((n,w,g),pulls(img,g,**k))) or 'none') for g in(1,2,3,4,5))) for n,img in B.items()]
    ok=[]; W=sorted({k[1] for k in R})
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    chg={(w,g):(R['20.19f',w,g],R['20.19g rebuilt',w,g]) for w in W for g in(1,2,3,4,5)}
    same=[k for k,(a,b) in chg.items() if a==b]; hv=[k for k,(a,b) in chg.items() if a and b and abs(b[0]/a[0]-.5)<.02]; print('   first pull halved:',hv); print('   unchanged:',same)
    say('U0',len(hv)+len(same)==len(chg),'every first pull is either halved or as it was'); say('U1',bool(hv),'the edit does something'); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
