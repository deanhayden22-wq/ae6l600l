#!/usr/bin/env python3
"""Row 512: the cold-start checks' input filter 0x02B68E and the P050E judge 0x02B7C0, run from the ROM code with a cold start fed in; and the flag [5DBC] of 0x014D20 for every combination of its three inputs.   p050e_cold_start_heat.py"""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M,emu_requested_torque as T
A=lambda a:0xFFFF0000|a; ok=[]
def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t,flush=True)
class E:
    def __init__(s): s.e=T.machine(T.REAL); s.e.init[:]=b'\x01'*len(s.e.init); [s.e.write(A(a),1,0) for a in range(0x6BB0,0x6C40)]
    def f(s,a,v=None):
        if v is None: return struct.unpack('>f',struct.pack('>I',s.e.read(A(a),4)))[0]
        s.e.write(A(a),4,T.f2b(v))
def start(ect,mapk,asked,got,pump_s=0.,rpm=1300.,target=1300.):
    """asked / got: cold-start retard wanted ([7FBC]) and really on the timing, degrees"""
    m=E(); e=m.e; n=0
    for a,v in((0x6354,ect),(0x6898,745.),(0x7F0C,15.),(0x6624,rpm),(0x895C,target),(0x61FC,mapk),(0x7FBC,asked)): m.f(a,v)
    e.write(A(0xB71C),1,0); e.write(A(0x6BE7),1,1); r=None; seen=[]
    for i in range(520):                                                     # one call every 32 ms; [67EC] counts 8 ms passes
        p=4*i; e.write(A(0x67EC),2,p); e.write(A(0x8E46),1,int(p*.008<pump_s)); [m.f(0x7E90+4*j,15.-got) for j in range(4)]
        e.call(0x2B68E); e.call(0x2B7C0); seen.append(m.f(0x6BC4))
        if r is None and e.read(A(0x6BE8),1): r=(p*.008,m.f(0x6BC4),m.f(0x6BCC),e.read(A(0x6BE9),1))
    return r,seen
if __name__=='__main__':
    print('coolant C, intake pressure mmHg, retard wanted, retard on the timing, air pump s | judged at s, value, limit, P050E fault')
    J=[(20,350,15,15,0),(20,350,15,0,0),(20,350,15,1.,0),(20,350,15,6,0),(0,350,15,15,0),(-10,350,15,15,0),(-10,350,15,15,23),(20,250,15,15,0),(20,150,15,15,0),(20,350,4,4,0),(20,350,15,-3,0),(20,250,15,0,0),(20,200,15,0,0),(40,350,15,0,0),(40,250,15,0,0)]; R={}
    for j in J: r,s=start(*map(float,j)); R[j]=r; print('  ',*j,'|','not judged' if r is None else '%.1f  %.1f  %.1f  %d'%r)
    say('H1',R[J[0]] and abs(R[J[0]][0]-14)<.1,'judged once, 14 s after the start')
    say('H2',all(r is None or r[3]==int(r[1]<r[2]) for r in R.values()) and abs(R[J[0]][1]-R[J[1]][1]-50)<.1,'fault exactly when the value is under the limit; retard that reaches the timing is worth 50, missing retard alone is no fault at 350 mmHg')
    say('H3',R[J[9]] is None,'no judgement when under 5 degrees are asked for')
    say('H4',R[J[5]][2]>199 and R[J[6]][2]>R[J[5]][2],'at -10 C the limit is 200; the pump adds 150 to value and limit')
    F={}
    for s18 in(1,2,3,0x42,0x43):
        for s1c in(0,1):
            for s1a in(0,1):
                m=E(); [m.e.stub(a,r0=0) for a in(0xBE81C,0xBE82C)]; m.e.write(A(0x5DBC),2,0x00FF); [m.e.write(A(a),1,v) for a,v in((0xB018,s18),(0xB01C,s1c),(0xB01A,s1a))]; m.e.call(0x14D20); F[s18,s1c,s1a]=m.e.read(A(0x5DBC),1)
    say('H5',{k for k,v in F.items() if v}=={(2,1,0),(3,1,0)},'[5DBC] = 1 only with service session 2 or 3, code storing stopped (service 0x85) and [B01A] = 0: %s'%[k for k,v in F.items() if v])
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
