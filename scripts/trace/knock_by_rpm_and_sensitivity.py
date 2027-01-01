#!/usr/bin/env python3
"""Row 410: the least margin of the knock detector by rpm (threshold factor 0x0AE6D4 x spread floor 0x0AE290, items 59 and 148), beside how often the logs step and flag at each rpm.  Steps: load 0.95 to 1.3, all gears; flag: load 0.3 to 0.9.  The log part needs the raw logs.
A flag lasts one firing, so a log row shows it with chance (row rate x time per firing): the rate per 1000 firings is flagged rows / rows.  Also: is 5th gear steadier, so that the spread sits at its floor there?"""
import bisect,csv,glob,hashlib,math,os,struct,sys
from collections import defaultdict
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); R=os.path.join(H,'..','..'); sys.path[:0]=[H,os.path.join(H,'..')]
import desc_types as T
from highway_knock_by_rev import rng
LOGS=[x for p in('*/log0*.csv','April/*/log0*.csv') for x in glob.glob('/home/dean/personal/ae6l600l/logs/'+p) if '/_' not in x and '/wot' not in x]
B=(1600,2000,2400,2800,3100,3350,3600,4000,4800,6000)
def one(f):
    o=defaultdict(lambda:[0.,0]); g=defaultdict(lambda:[0,0]); p=None; last=close=-99.; h=hashlib.md5(open(f,'rb').read()).hexdigest()
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mph,maf,fb,fl,acc,ect=[float(r[k]) for k in('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator','ECT')]
        except Exception: continue
        if acc<1.: close=t
        if p and 0<t-p[0]<.5 and ect>160 and B[0]<=rpm<B[-1]:
            b=B[bisect.bisect_right(B,rpm)-1]; L=60*maf/rpm; top='5th' if 1000*mph/rpm>23 else 'other'
            if 1.<=L<1.3:
                q=o[b,top]; q[0]+=(t-p[0])/60
                if (p[1]-fb>.2 or .95<p[2]-fl<1.05) and t-close>=1.5: q[1]+=t-last>3; last=t
            if 'KNOCK_FLAG' in r and .3<=L<.9 and t-close>=1.5: q=g[b,top if L<.6 else top+' up']; q[0]+=1; q[1]+=r['KNOCK_FLAG'] not in('','0','0.0')
        p=(t,fb,fl)
    return f,h,dict(o),dict(g)
if __name__=='__main__':
    def at(x,y,v): i=max(0,min(len(x)-2,bisect.bisect_right(x,v)-1)); u=max(0.,min(1.,(v-x[i])/(x[i+1]-x[i]))); return y[i]*(1-u)+y[i+1]*u
    r=open(os.path.join(R,'rom','AE5L600L 20g rev 20.19e.bin'),'rb').read(); F=T.read_table(r,0xAE290); kx=struct.unpack_from('>18f',r,0xD5C0C); row=struct.unpack_from('>18f',r,0xD5C5C); assert struct.unpack_from('>II',r,0xAE6D4+4)[0]in(0xD5C0C,0xD5C54) and row[:18]==struct.unpack_from('>18f',r,0xD5C5C+72)
    M=lambda v:at(kx,row,v)*at(F['axes']['x'],F['values'],v)
    print('rpm: least margin in counts, and as a factor of the raw signal |',' '.join('%d: %.1f x%.2f;'%(v,M(v),2**(M(v)/32)) for v in(800,1600,2000,2400,2800,3200,3600,4000,4800,5600,6400)))
    O=defaultdict(lambda:[0.,0]); G=defaultdict(lambda:[0,0]); seen=set()
    with Pool(11) as p: Z=p.map(one,sorted(LOGS),1)
    for f,h,o,g in Z:
        if h in seen: continue
        seen.add(h)
        for A,a in((O,o),(G,g)):
            for k,v in a.items(): A[k][0]+=v[0]; A[k][1]+=v[1]
    print('per 1000 firings (two firings a turn): incidents of steps at load 1.0 to 1.3 with 95 % range, against flags at load 0.3 to 0.6 and 0.6 to 0.9'); W=[0.,0.,0]
    for t in('5th','other'):
        for b,e in zip(B,B[1:]):
            m,c=O[b,t]; x=G[b,t]; y=G[b,t+' up']
            if m<1 or x[0]<5000: continue
            k=m*2*(b+e)/2/1000; lo,hi=rng(c,k); print('   %-5s %d to %d | %5.1f min, %2d: %.2f (%.2f to %.2f) | %.2f (%d of %d) | %.2f (%d of %d)'%(t,b,e,m,c,c/k,lo,hi,1000*x[1]/x[0],x[1],x[0],1000*y[1]/max(1,y[0]),y[1],y[0])); W[0]+=k*1000*(x[1]+y[1])/(x[0]+y[0]); W[2]+=c
    print('all together: %d incidents at load 1.0 to 1.3; %.0f would come if every firing there flagged as often as at load 0.3 to 0.9 and the same rpm and gear'%(W[2],W[0]))
