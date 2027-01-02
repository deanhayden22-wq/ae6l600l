#!/usr/bin/env python3
"""Row 406: does scripts/score_log.py count right?  Made-up logs with a known number of minutes and incidents, and the chances by throwing dice.  Needs no raw log."""
import contextlib,csv,io,os,random,sys,tempfile
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import score_log as S
COL=('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator','ECT','IAT','Trgt_Boost')
def log(path,parts,t=0.):
    """parts: (seconds, rpm, load, mph per 1000, pedal, {second: (FBKC, FLKC) from then on})"""
    with open(path,'w',newline='') as h:
        w=csv.writer(h); w.writerow(COL)
        for sec,rpm,load,g,acc,ev in parts:
            fb=fl=0.; n=round(sec*25); E=sorted(ev.items())
            for i in range(n):
                while E and i/25>=E[0][0]: fb,fl=E.pop(0)[1]
                w.writerow([round(t,3),rpm,rpm*g/1000,load*rpm/60,fb,fl,acc,190,70+i%7,8 if acc<60 else 17]); t+=.04
def score(*f):
    o=io.StringIO()
    with contextlib.redirect_stdout(o): c=S.main(list(f))
    return o.getvalue(),c
def zones(*f):
    seen=set(); T=[[0.,0,0] for _ in S.ZONES]
    for x in f:
        for t,q in zip(T,S.read(x,seen)[0]):
            for i in range(3): t[i]+=q[i]
    return [(round(a/60,2),b,c) for a,b,c in T]
if __name__=='__main__':
    ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    with tempfile.TemporaryDirectory() as d:
        P=lambda n:os.path.join(d,n); HW=(3300,1.,25.3)
        log(P('a.csv'),[(600,*HW,30,{100:(-1.4,0),101:(-2.8,0),130:(0,0),300:(0,-1),301:(0,0),400:(-.1,0)})]); z=zones(P('a.csv')); print('   ten minutes, three steps in two incidents:',z); say('S1',z[0]==(10.,3,2) and z[1][0]==z[2][0]==0,'highway minutes, steps and incidents')
        log(P('b.csv'),[(600,*HW,30,{100:(0,-3),200:(0,0)}),(2,*HW,0,{}),(60,*HW,30,{1:(-1.4,0)})]); z=zones(P('b.csv')); say('S2',z[0][1]==0,'a change of the learned cell by 3 and a step 1 s after a lift do not count %s'%(z[0],))
        log(P('c.csv'),[(6,2000,1.1,12.,40,{2:(-1.4,0)}),(6,2000,1.1,20.,40,{2:(-1.4,0)}),(6,2000,1.1,25.,40,{}),(6,2000,.8,12.,40,{2:(-1.4,0)}),(6,2700,1.1,12.,40,{2:(-1.4,0)})]); z=zones(P('c.csv')); say('S3',z[1]==(.1,1,1) and z[2]==(.2,1,1),'low and high gears apart, other rpm and load left out %s'%z)
        whole=open(P('a.csv')).read()+''.join(open(P('c.csv')).readlines()[1:]); open(P('day.csv'),'w').write(whole); x,y=zones(P('a.csv'),P('c.csv')),zones(P('a.csv'),P('c.csv'),P('day.csv')); say('S4',x==y,'a day file made of the same logs adds nothing')
        open(P('x.csv'),'w').write('time,RPM\n1,2\n'); t,c=score(P('x.csv')); say('S5','columns missing' in t and c==1,'a file without the columns is named and left out')
        log(P('p.csv'),[(5,4000,3.,8.,100,{})]); say('S6','longest 5.0 s' in score(P('p.csv'))[0] and 'still to be driven' not in score(P('p.csv'))[0],'a pull of 5 s is seen')
        log(P('q.csv'),[(3600,*HW,30,{})]); t=score(P('q.csv'))[0]; say('S7','FEWER' in t.split('\n')[2] if t.startswith('1 log') else False,'an hour without an incident is called fewer')
    with tempfile.TemporaryDirectory() as d:
        f=os.path.join(d,'r.csv'); log(f,[(2,2000,1.1,12.,0,{}),(5,2000,1.1,12.,40,{.7:(-1.4,0),4.5:(-2.8,0)})]); t=score(f)[0]; say('S9','1 of 2 in the first second after a press' in t and '0.8 s after a press' in t,'a step 0.7 s after a press is named, one at 4.5 s is not (item 1219)')
    M,N=52.,17; random.seed(4); w=[0,0,0]; n=4000
    for _ in range(n):                                                                     # nothing changed: both counts drawn from one rate, 30 new minutes
        a,b=[sum(1 for _ in iter(lambda q=[0.]:(q.__setitem__(0,q[0]+random.expovariate(.33)),q[0]<T)[1],False)) for T in(30.,M)]; v=S.verdict(a,30.,b,M); w[0]+=v[0]=='F'; w[1]+=v[0]=='M'
    print('   nothing changed, 30 minutes: says FEWER in %.1f %%, MORE in %.1f %% of %d tries'%(100*w[0]/n,100*w[1]/n,n)); say('S8',w[0]/n<.1 and w[1]/n<.1,'each wrong verdict comes up less than one time in ten')
    print('   highway: most incidents that give FEWER after minutes:',', '.join('%d: %s'%(m,max((k for k in range(40) if S.verdict(k,m,N,M)[0]=='F'),default='none')) for m in(10,15,20,30,45,60,90)))
    print('   pull-away: after minutes:',', '.join('%.1f: %s'%(m,max((k for k in range(40) if S.verdict(k,m,6,1.24)[0]=='F'),default='none')) for m in(.5,1,2,3,5)))
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
