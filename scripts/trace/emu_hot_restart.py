#!/usr/bin/env python3
"""Row 489: a restart with the engine hot (coolant 90 C, as after a fuel stop), intake air 25 C and 60 C.  Real start as in emu_real_start.py: 1.2 s cranking at 200 rpm, then the engine runs by itself.
1. the start itself, second by second: mixture factor, timing, rpm.   2. every ECUFlash table a tenth up and down, which ones act in cranking plus 10.8 s, and which of them do not act in the starts at 0, 20 and 50 C of item 662.
emu_hot_restart.py [workers]"""
import json,os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_what_each_table_moves as P,emu_what_tables_move_more as M,emu_tables_without_effect_again as A
RS=M.E.RS; F32=lambda v:D.bits(float(v)); SEC=(0,1,2,3,5,8,12,20,40)
def car(cool,air):
    c=RS.Start(start=float(cool))
    c.hold(0x6364,4,F32(air)); return c
def course(cool,air):
    c=car(cool,air); o=[]
    def f(cc,t):
        s=(t-c.t00-1200)/1000
        if s in SEC: o.append('%ds: mix %.2f, timing %.0f, %d rpm'%(s,cc.f(0x7310),cc.f(0x7E90),cc.true))
    c.run(1200); c.run(SEC[-1]*1000+1,f); return '; '.join(o)
if __name__=='__main__':
    w=int(sys.argv[1]) if len(sys.argv)>1 else 4
    for k in((20,25),(90,25),(90,60)): print('coolant %d C, intake air %d C: %s'%(*k,course(*k)),flush=True)
    J={(n,k):f for n,t in P.tables().items() for k,f in A.edits(t).items() if k in('+10%','-10%')}; D.OUT=D.OUT+(('tip-in pulse',0x7C3C,1.),('cranking pulse',0x72FC,10.)); O=json.load(open(P.DATA)); old=set(O['start']['moved'])|set(O['coldstart']['moved'])|set(O['crank']['moved'])
    for air in(25,60):
        c=car(90,air); o={}
        for (t,k),d in D.compare(c,J,12000,workers=w,group=6,step=lambda c,ms,each:c.run(ms,each)).items(): o.setdefault(t,{})[k]=d
        print('\ncoolant 90 C, intake air %d C: %d of %d tables act'%(air,len(o),len(P.tables())))
        for t in sorted(o): print('  %s %s: %s'%('NEW' if t not in old else '   ',t,P.word(o[t])))
        sys.stdout.flush()
