#!/usr/bin/env python3
"""Row 457: the zone of the timing added in 20.19g in scripts/score_log.py.  Made-up logs: too short, long enough, one knock, two knocks, and rows next to the zone.  Needs no raw log."""
import os,sys,tempfile
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_score_log as E
if __name__=='__main__':
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    with tempfile.TemporaryDirectory() as d:
        def run(n,parts): f=os.path.join(d,n+'.csv'); E.log(f,parts); t=E.score(f)[0].split('\n'); i=next(k for k,l in enumerate(t) if 'added timing of 20.19g' in l); print('  ',n,'|',t[i+1].strip()[:60],'|',t[i+2].strip()); return t[i+1],t[i+2]
        Z=(4500,1.7,25.3,45); a=run('short',[(60,*Z,{})]); say('Z1','1.0 min, 0 inc' in a[0] and '1.3 more minutes' in a[1],'one minute: says how much is missing')
        a=run('enough',[(150,*Z,{})]); say('Z2','2.5 min, 0 inc' in a[0] and 'more than 0.9' in a[1] and 'more minutes' not in a[1],'two and a half minutes: one a minute is ruled out')
        a=run('one',[(150,*Z,{50:(0,-1)})]); say('Z3','1 incidents' in a[0] and 'a warning' in a[1],'one fall of FLKC by 1.0 is a warning')
        a=run('two',[(150,*Z,{50:(0,-1),80:(0,0),100:(0,-1)})]); say('Z4','2 incidents' in a[0] and 'take the added timing out' in a[1],'two: take it out again')
        a=run('beside',[(60,3900,1.7,25.3,45,{}),(60,4500,1.3,25.3,45,{5:(0,-1)}),(60,4500,2.2,25.3,45,{})]); say('Z5','0.0 min, 0 inc' in a[0],'rows next to the zone do not count')
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
