#!/usr/bin/env python3
"""Row 465: docs/tables-without-effect.md (item 417) was made reader by reader.  Does the engine really not care?  Every table on that list is changed in the whole running program: a tenth of its largest value up and down, and all cells to half and to one and a half,
during a pedal press, a full pull, a pedal lift with fuel cut, cranking at 200 rpm, a start at 20 C, steady cruise, and with a hot engine.  Eleven outputs are compared (tip-in and cranking pulse too).  Tables known to work are changed the same way, to show that the test sees them.
Stored ROM sums are corrected with each change.  Nothing in rom/ is changed."""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,check_tune as CT,emu_editor_limits as M,emu_undefined_levers_more as E,emu_undefined_tables_lever as L,emu_knock_whole_program as K
ROM=M.ROMS['20.19e']; FM={'float':('>f',-3e38,3e38),'uint8':('>B',0,255),'uint16':('>H',0,65535),'int8':('>b',-128,127),'int16':('>h',-32768,32767)}
WORK=('Throttle Tip-in Enrichment B','Cranking Fuel Injector Pulse Width A (ECT)','Target Boost_','Primary Open Loop Fueling (KCA Alternate Mode)','Base Timing Primary Non-Cruise','Requested Torque Limit A (Per Gear/Engine Speed)')
def edits(t):
    """four changes of one table"""
    f,lo,hi=FM[t.scaling.storagetype]; n=t.n_cells; w=t.byte_length//n; v=[struct.unpack_from(f,ROM,t.address+w*i)[0] for i in range(n)]; m=max(map(abs,v)) or (1. if f=='>f' else 10); r={}
    for k,g in(('+10%',lambda x:x+.1*m),('-10%',lambda x:x-.1*m),('half',lambda x:x*.5),('x1.5',lambda x:x*1.5)):
        q=[max(lo,min(hi,g(x))) for x in v]; q=q if f=='>f' else [round(x+(.5 if k=='+10%' else -.5 if k=='-10%' else 0)) for x in q]; q=[max(lo,min(hi,x)) for x in q]
        ch=[(t.address+w*i,struct.pack(f,b)) for i,(a,b) in enumerate(zip(v,q)) if struct.pack(f,a)!=struct.pack(f,b)]
        if ch: r[k]=L.poke(ch)
    return r
def cruise(): c=K.Knock('20.19e',3000,.6); c.hold(0x6354,4,D.bits(90.)); c.drive(8000); return [('cruise',c,None,1000)]
def crank(): return [('crank',E.W.Car('20.19e',dict(rpm=200.,speed=0.,pedal=1.,map=700.,maf=1.4),gear=0,force={0x726C:1,**{a:20. for a in(0x6354,0x6350,0x4144)}}),None,1500)]
if __name__=='__main__':
    dead=CT.dead(); T={t.name:t for t in CT.D.tables if t.address in dead or t.name in WORK}; J={(n,k):f for n,t in T.items() for k,f in edits(t).items()}; o={}
    D.OUT=D.OUT+(('tip-in pulse',0x7C3C,1.),('cranking pulse',0x72FC,10.))
    print(len(T)-len(WORK),'tables of the list and',len(WORK),'that work;',len(J),'changes')
    for m in(E.press,E.pull,E.lift,crank,E.startn,cruise,E.heat):
        for n,c,go,ms in m():
            for (t,k),d in D.compare(c,J,ms,group=12,step=go).items(): o.setdefault(t,{}).setdefault(n,{})[k]=d
    for t in sorted(T,key=lambda x:(x in WORK,x)):
        print('  %-5s %-62s %s'%('works' if t in WORK else 'list',t,'nothing moves' if t not in o else ' | '.join('%s: %s'%(n,', '.join('%s %s'%(k,' '.join('%s %+.2f'%(a,b) if isinstance(b,float) else str(a) for a,b in list(d.items())[:3])) for k,d in v.items())) for n,v in o[t].items())[:330]))
    a=[t for t in T if t not in WORK and t in o]; b=[t for t in WORK if t not in o]; print('T1','PASS' if not b else 'FAIL','every table known to work is seen; missed:',b); print('T2','PASS' if not a else 'FAIL','nothing on the list moves an output; moved:',a); print('ALL PASS 2' if not a and not b else 'FAIL'); sys.exit(bool(a or b))
