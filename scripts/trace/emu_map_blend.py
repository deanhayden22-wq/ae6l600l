#!/usr/bin/env python3
"""Row 477: what happens while the Cruise and the Non-Cruise maps are mixed ([90A8] between 0 = Cruise and 1)?  Whole program, steady points, [90A8] held at 0, 0.1 .. 1; then a real change-over, where the program moves [90A8] itself.
B1: in between, every output stays between (or within 0.15 degree / 0.2 % of) the straight line from one end to the other.  B2: in a real change-over (5th gear, a little more pedal) timing and cam move in small steps over the one-second ramp."""
import os,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,emu_what_tables_move_more as M,emu_editor_limits as R
K,W,E=M.K,M.W,M.E; OUT=('load','timing','mixture factor','plate','duty','boost target mm','cam target'); AD={n:a for n,a,_ in D.OUT}; AD['cam target']=0x9244
TOL={'load':.01,'timing':.15,'mixture factor':.003,'plate':.3,'duty':.5,'boost target mm':3.,'cam target':.2}
def point(k):
    """every weight starts from the same moment of the same run (a forked copy), so nothing that fades with time gets in"""
    n,r,l=k; st=dict(K.state(n,r,l),speed=r*.0385); c=W.Car(n,st,gear=5,force=M.WARM); c.drive(9000); o=[]; D.OUT=tuple((x,AD[x],0.) for x in OUT)
    for w in [i/10 for i in range(11)]:
        def first(c,w=w): c.e.set({0x90A8:w})
        a=D.trial(c,[first,lambda c:c.drive(1495)],5,lambda c,ms,each:c.drive(ms,each)); assert not isinstance(a,str),a; o.append([round(x,3) for x in a[1]])
    return k,o
def change(n):
    """5th gear, light pedal until the Cruise maps are in, then a little more pedal until they are out"""
    lo=dict(rpm=2400.,speed=80.,pedal=E.P.ped(6),map=430.,maf=K.volts(n,2400/60*.45)); c=W.Car(n,lo,gear=5,force=M.WARM); rec=[]
    def each(cc,t): rec.append([t,cc.f(0x90A8),cc.b(0x90BE)]+[cc.f(AD[x]) for x in OUT])
    c.drive(9000,each); o=[]
    for a,b in(('out',None),):
        if b is None: rec.clear(); c.state(dict(lo,pedal=E.P.ped(22))); c.drive(4000,each); b=rec
        mv=[j for j in range(1,len(b)) if b[j][1]!=b[j-1][1] and b[j][0]>1500 or (a=='out' and b[j][1]!=b[j-1][1])]
        if not mv: o.append((a,'no change-over')); continue
        s,e=mv[0],mv[-1]; w=b[max(0,s-20):e+20]; o.append((a,e-s+1,round(b[s-1][1],2),round(b[e][1],2),{x:(round(w[0][3+q],2),round(w[-1][3+q],2),round(max(abs(w[j][3+q]-w[j-1][3+q]) for j in range(1,len(w))),3)) for q,x in enumerate(OUT)},len(mv)))
    return n,o
if __name__=='__main__':
    P=[(n,r,l) for n in('stock','20.19e') for r in(1400,1800,2400,3150,3500,3850,4600,5400) for l in(.3,.6,.9,1.2,1.6,2.2)]; bad=[]; big={}
    with Pool(8) as p: A=p.map(point,P,1); C=p.map(change,['stock','20.19e'],1)
    for (n,r,l),o in A:
        for q,x in enumerate(OUT):
            a,b=o[0][q],o[-1][q]; d=max(abs(v[q]-(a+(b-a)*i/10)) for i,v in enumerate(o)); y=big.setdefault((n,x),[0.,None,0.,None])
            if abs(b-a)>abs(y[0]): y[:2]=[round(b-a,2),(r,l)]
            if d>y[2]: y[2:]=[round(d,3),(r,l)]
            if d>TOL[x]: bad.append((n,r,l,x,[v[q] for v in o]))
    print('file   output            largest difference between the two ends (rpm, load) | largest distance from the straight line')
    for (n,x),y in big.items(): print('%-6s %-16s %8s %-12s | %7s %s'%(n,x,y[0],y[1],y[2],y[3]))
    for b in bad[:25]: print('  off the line:',*b)
    for n,o in C:
        for x in o: print('  change-over',n,*x)
    print('B1','PASS' if not [b for b in bad if b[0]=='20.19e'] else 'FAIL',len(bad),'points off the line')
    st={n:o[0] for n,o in C}; w=max(v[4][x][2] for v in st.values() for x in('timing','cam target')); print('B2','PASS' if w<.3 and all(900<v[1]<1100 for v in st.values()) else 'FAIL','largest single step of timing or cam %.2f degrees, change-over %s ms'%(w,[v[1] for v in st.values()])); print('ALL PASS 2' if w<.3 and not [b for b in bad if b[0]=='20.19e'] else 'NOT ALL')
