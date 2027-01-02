#!/usr/bin/env python3
"""Rows 446 and 447: the test of emu_which_cells_steer.py in other states (warm idle, idle at 20 C, coasting at 2500 rpm with the pedal closed), and for the cells of the self-tests and the kept cells (items 446 to 449) in all five states.
emu_which_cells_steer_elsewhere.py states | tests.  Nothing in rom/ is changed."""
import os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..'),os.path.join(H,'..','mapping')]
import change_and_compare as D,emu_which_cells_steer as S,emu_undefined_tables_lever as L,emu_knock_whole_program as K,emu_idle_whole_program as I
def coast():
    c=K.Knock('20.19e',2500,.9); c.hold(0x6354,4,0x42B40000); c.drive(5000); c.state(dict(rpm=2500.,speed=2500/35.,pedal=I.PED0,map=180.,maf=K.volts('20.19e',6.))); c.drive(3000); return c
if __name__=='__main__':
    what=sys.argv[1]; C=S.cells() if what=='states' else S.cells(('cells_self_tests_first','cells_self_tests_second','cells_without_store','small_open_questions'),0x2000); print(len(C),'cells tried'); P=list(L.points()); hit={}
    if what=='states': P=P[2:]
    P.append(('coasting',coast(),None)); J={a:D.hold_other(a,C[a][0]) for a in C}
    for n,c,st in P:
        for a,d in D.compare(c,J,400,step=st).items(): hit.setdefault(a,{})[n]=d
    S.table(C,hit,open(S.ROOT+'/docs/corrections.md').read())
