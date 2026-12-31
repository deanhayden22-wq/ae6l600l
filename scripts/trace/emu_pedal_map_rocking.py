#!/usr/bin/env python3
"""Row 323: how steep the pedal is where the car rocks in 2nd gear (item 501): torque request and plate per 1 % pedal at 1600 to 2800 rpm, stock and tune, and the 5 Hz swing with a flatter copy in memory.  About 1 minute."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,rom_checksum,whole_car as W
from emu_knock_whole_program import volts
MAPS=['Requested Torque (Accelerator Pedal) SI-DRIVE '+x for x in('Sport','Sport Sharp','Intelligent')]
def flat():
    """20.19e with, in the rows 1600 to 2800 rpm, a straight line in the columns between the first at or over 5 % and the last at or under 32 % pedal"""
    r=bytearray(M.ROMS['20.19e']); D=defs.load()
    for n in MAPS:
        t=D.get(n); X=[float(x) for x in t.x_axis.read(r)]; Y=[float(y) for y in t.y_axis.read(r)]; nx=len(X); w=t.byte_length//t.n_cells
        a=min(i for i,x in enumerate(X) if x>=5); b=max(i for i,x in enumerate(X) if x<=32)
        for j,y in enumerate(Y):
            if 1600<=y<=2800:
                g=lambda i:int.from_bytes(r[t.address+(j*nx+i)*w:t.address+(j*nx+i+1)*w],'big'); lo,hi=g(a),g(b)
                for i in range(a+1,b): r[t.address+(j*nx+i)*w:t.address+(j*nx+i+1)*w]=round(lo+(hi-lo)*(X[i]-X[a])/(X[b]-X[a])).to_bytes(w,'big')
    return bytes(rom_checksum.fix(r))
N=('stock','20.19c','20.19e','straight line'); M.ROMS[N[3]]=flat()
import emu_logged_stutter as L
def sweep(k):
    n,rpm=k; st=lambda v:dict(rpm=rpm,pedal=v,map=370.,maf=volts(n,.42*rpm/60),speed=15.8*rpm/1000)
    c=W.Car(n,st(1.15),gear=2,force={0x6354:90.,0x971C:0,0x9704:0}); c.drive(48000); o=[]
    for i in range(14): c.state(st(1.1+.064*i)); c.drive(900); o.append((c.f(0x64D8),c.f(0x8558),c.f(0x8CE0)))
    return k,o,dict(c.e.bad)
def steep(o,j): return [(round((p[0]+q[0])/2,1),round((q[j]-p[j])/(q[0]-p[0]),2)) for p,q in zip(o,o[1:]) if q[0]-p[0]>.5]
if __name__=='__main__':
    R=(1600.,2000.,2400.,2800.)
    with Pool(9) as p: A=p.map_async(sweep,[(n,r) for n in N for r in R],1); B=p.map_async(L.go,[(n,2400.,0.,1.3,5.) for n in N],1); A,B=A.get(),B.get()
    T={};ok=[]; print('version, rpm | (pedal %, torque request per 1 % pedal) ... | (pedal %, plate per 1 % pedal) ...')
    for k,o,_ in A: T[k]=(steep(o,1),steep(o,2)); print('  ',*k,'|',*T[k][0],'|',*T[k][1])
    G={k[0]:(r['torque request'],r['plate target'],t) for k,r,t,_ in B}; print('pedal swing of +-1.3 %, 5 Hz, 2400 rpm: torque request mean, swing | plate mean, swing | tip-in pulses in 6 s'); [print('  ',n,'|',*G[n][0][:2],'|',*G[n][1][:2],'|',G[n][2]) for n in N]
    top=lambda n,j:max(v for r in R for q,v in T[n,r][j] if 8<q<20)
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    say('M0',not any(z[-1] for z in A+B),'every function ran')
    say('M1',abs(top('20.19c',0)-top('20.19e',0))<.5,'steepest torque request per 1 % between 8 and 20 % pedal: '+str({n:round(top(n,0),1) for n in N}))
    say('M2',top('straight line',0)<top('20.19e',0),'steepest plate per 1 %: '+str({n:round(top(n,1),2) for n in N}))
    say('M3',G['straight line'][0][1]<=G['20.19e'][0][1]*1.02,'swing of the torque request with the straight line %.1f against %.1f; pulses %d against %d'%(G['straight line'][0][1],G['20.19e'][0][1],G['straight line'][2],G['20.19e'][2]))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok))
