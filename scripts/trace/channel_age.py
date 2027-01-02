#!/usr/bin/env python3
"""Row 494: how old can a logged value be?  Every channel of logs/logcfg.txt: the RAM cell it comes from (for a short scan-tool number: the first RAM address its getter loads, table 0x06423C) is watched every ms while rpm, pressure, airflow and pedal all move without a stop.
Shown: how often the cell changes (middle and longest gap, ms) at 3000 and 6000 rpm.  A cell that only changes now and then by nature (gear, learned values, counters) is marked with the number of changes seen.   channel_age.py [logcfg.txt]"""
import math,os,re,struct,sys,statistics as st
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_knock_whole_program as K,emu_what_tables_move_more as M
def cell(r,i):
    """RAM cell behind a logged address"""
    if i>0xFFFF: return 0xFFFF0000|(i&0xFFFF)
    g=struct.unpack_from('>I',r,0x06423C+4*i)[0]
    for a in range(g,g+40,2):
        w=struct.unpack_from('>H',r,a)[0]
        if w>>12==13: v=struct.unpack_from('>I',r,(a&~3)+4+4*(w&255))[0]
        elif w>>12==9: v=struct.unpack_from('>h',r,a+4+2*(w&255))[0]&0xFFFFFFFF
        else:
            if w==0x000B: return None
            continue
        if 0xFFFF2000<=v<0xFFFFC000: return v
def channels(p):
    n=None; o=[]
    for l in open(p,errors='replace'):
        m=re.match(r'\s*paramname\s*=\s*(\S+)',l); n=m[1] if m else n; m=re.match(r'\s*paramid\s*=\s*0x([0-9A-Fa-f]+)',l)
        if m and n: o.append((n,int(m[1],16)))
    return o
EXTRA=[('(fuel factor)',0xFF7310),('(ECU load)',0xFF63F8),('(plate target)',0xFF8CE0)]; GIVEN=('RPM','MPH')   # cells not in the logger file; values the run sets itself every ms
if __name__=='__main__':
    p=sys.argv[1] if len(sys.argv)>1 else '/home/dean/personal/ae6l600l/logs/logcfg.txt'; C=channels(p)+EXTRA; r=open(os.path.join(H,'..','..','rom','AE5L600L 20g rev 20.19e.bin'),'rb').read(); A={n:cell(r,i) for n,i in C}; T={}
    for rpm in(3000,6000):
        c=K.Knock('20.19e',rpm,1.2); c.hold(0x6354,4,0x42B40000); c.drive(6000); ch={n:[] for n in A}; old={}
        def f(cc,t):
            m=t-t0; s=math.sin(m/700.)
            if m in(1500,1600,3200): cc.hits(1)
            cc.state(dict(rpm=rpm+150*math.sin(m/430.)+m*.01,speed=rpm*.03+2*s,pedal=2.+.25*s,map=100+1.2*640+90*s,maf=K.volts('20.19e',rpm/60*(1.2+.14*s))))
            for n,a in A.items():
                if a is None: continue
                v=cc.e.raw(a&0xFFFF,4)
                if n in old and old[n]!=v: ch[n].append(t)
                old[n]=v
        t0=c.t; c.drive(5000,f); T[rpm]=ch
    print('channel        address     cell      changes  gap ms: middle / longest, 3000 rpm        6000 rpm')
    for n,i in C:
        w=[]
        for rpm in(3000,6000):
            x=T[rpm][n]; g=[b-a for a,b in zip(x,x[1:])]; w.append('%5d  %6s / %-6s'%(len(x),*(('%.0f'%st.median(g),max(g)) if g else ('-','-'))))
        print('%-13s 0x%06X  %s  %s'%(n,i,'%08X'%A[n] if A[n] else '?       ','      '.join(w) if n not in GIVEN else 'set by the run itself, not measured'))
