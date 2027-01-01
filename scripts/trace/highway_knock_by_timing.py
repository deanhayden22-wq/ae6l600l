#!/usr/bin/env python3
"""Row 402: knock in the 5th gear cruise zone (3100 to 3600 rpm, log load 0.90 to 1.15) by the timing the engine really got, over all raw logs since April; knock steps taken as in highway_knock_by_rev.py.
And: does any rev differ from stock in a knock detector or knock correction number?  Needs the raw logs for the first part."""
import csv,glob,hashlib,math,os,re,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); R=os.path.join(H,'..','..'); sys.path[:0]=[H,os.path.join(H,'..')]
import defs
from highway_knock_by_rev import rng
LOGS=[x for p in('*/log0*.csv','April/*/log0*.csv') for x in glob.glob('/home/dean/personal/ae6l600l/logs/'+p)]
BIN=lambda t:min(23,max(17,math.floor(t)))
def KEYS(hist,iat,load):
    b,i,l=BIN(hist[0]),0 if iat<60 else 60 if iat<70 else 70 if iat<80 else 80 if iat<90 else 90,.9 if load<1. else 1.; return ('t',b),('i',i),('l',l),('s',i,l,b)
def one(f):
    o={}; fl0=0; lastf=-99.; last=close=-99.; p=None; h=hashlib.md5(open(f,'rb').read()).hexdigest(); hist=[]
    for r in csv.DictReader(open(f,errors='replace')):
        try: t,rpm,mph,maf,fb,fl,acc,iat,tim=[float(r[k]) for k in('time','RPM','MPH','MAF','FBKC','FLKC','Accelerator','IAT','Timing')]
        except Exception: continue
        if acc<1.: close=t
        kf=float(r.get('KNOCK_FLAG') or 0)>0
        free=tim-fb-fl; hist.append(free); hist=hist[-8:]; load=60*maf/max(rpm,1)
        if p and 0<t-p[0]<.5 and 3100<=rpm<=3600 and .9<=load<=1.15 and 23.<=1000*mph/rpm<=27.:
            for k in KEYS(hist,iat,load):
                q=o.setdefault(k,[0.,0]); q[0]+=(t-p[0])/60
            if (p[1]-fb>.2 or .95<p[2]-fl<1.05) and t-close>=1.5:
                if t-last>3:
                    for k in KEYS(hist,iat,load): o.setdefault(k,[0.,0])[1]+=1
                last=t
        if 'KNOCK_FLAG' in r and p and 0<t-p[0]<.5 and 3100<=rpm<=3600 and .3<=load<1.3 and 23.<=1000*mph/rpm<=27. and t-close>=1.5:
            k=('f',round(math.floor(load*10+1e-9)/10,1)); q=o.setdefault(k,[0.,0]); q[0]+=(t-p[0])/60; q[1]+=kf and not fl0 and t-lastf>3
            if kf: lastf=t
        fl0=kf; p=(t,fb,fl)
    return f,h,o
if __name__=='__main__':
    T=defs.load().tables; st=open(os.path.join(R,'rom','ae5l600l.bin'),'rb').read(); dif={}
    for f in sorted(glob.glob(os.path.join(R,'rom','*rev*.bin'))):
        r=open(f,'rb').read(); v=re.search(r'rev (.*)\.bin',f).group(1)
        for t in T:
            if t.address and t.byte_length and re.search(r'nock|IAM|Fine Corr|Feedback Corr|FLKC|FBKC',t.name) and r[t.address:t.address+t.byte_length]!=st[t.address:t.address+t.byte_length]: dif.setdefault(t.name,[]).append(v)
    REV=len(glob.glob(os.path.join(R,'rom','*rev*.bin'))); print('knock tables that differ from stock (%d revs looked at):'%REV); [print('   %-62s %s'%(n,'all' if len(v)==REV else ', '.join(v))) for n,v in dif.items()]
    lo,hi=0x0D2990,0x0D3000; und=[v for v in sorted(glob.glob(os.path.join(R,'rom','*rev*.bin'))) ]; X={i for f in und for i,(a,b) in enumerate(zip(open(f,'rb').read()[lo:hi],st[lo:hi])) if a!=b}; named={i-lo for t in T if t.address and t.byte_length for i in range(t.address,t.address+t.byte_length)}; print('bytes 0x0D2990 to 0x0D2FFF that any rev changed and no definition names:',[hex(lo+i) for i in sorted(X-named)] or 'none')
    import struct
    w=lambda a:struct.unpack_from('>I',st,a)[0]; rec=(0xAE26C,0xAE278,0xAE284,0xAE290,0xAE29C,0xAE2A8,0xAE2B4,0xAE2C0); part=[(0x43750,0x443FF),(0xA638,0xACF3),(0xAE200,0xAE2D8)]+[(a,a+4*(st[r+1] or 20)) for r in rec for a in(w(r+4),w(r+8))]
    print('detector code, its records and the numbers they point to: different from stock in',[os.path.basename(f) for f in und if any(open(f,'rb').read()[a:b]!=st[a:b] for a,b in part)] or 'no rev')
    Q={}; seen=set()
    with Pool(11) as p: Z=p.map(one,sorted(LOGS),1)
    for f,h,o in Z:
        if h in seen or '/_' in f or '/Older' in f: continue
        seen.add(h)
        for k,v in o.items(): q=Q.setdefault(k,[0.,0]); q[0]+=v[0]; q[1]+=v[1]
    for w,t in(('f','knock flag at 3100 to 3600 rpm in 5th, by log load, 3 s apart, no lift'),('t','timing without knock feedback, degrees (17 = all below 18, 23 = 23 and up)'),('i','intake air F from'),('l','log load from')):
        print(t,'| minutes, incidents, a minute, 95 % range'); [print('   %5s | %5.1f %3d  %.2f  %.2f to %.2f'%(k[1],m,n,n/m,*rng(n,m))) for k,(m,n) in sorted(Q.items()) if k[0]==w and m>1]
    def fit(a,name):
        """a = list of groups, each a list of (timing, minutes, incidents); the rate may differ freely between groups"""
        def ll(b): return sum(sum(n*b*(x-20) for x,_,n in g)-sum(n for _,_,n in g)*math.log(sum(m*math.exp(b*(x-20)) for x,m,_ in g)) for g in a if sum(y[1] for y in g)>0)
        G=[i/100 for i in range(-200,201)]; B=max(G,key=ll); ok=[i for i in G if ll(i)>ll(B)-1.92]; print('%s: one degree more timing = x %.2f incidents (95 %% range %.2f to %.2f)'%(name,math.exp(B),math.exp(min(ok)),math.exp(max(ok))))
    fit([[(k[1]+.5,m,n) for k,(m,n) in Q.items() if k[0]=='t']],'all together'); g={}
    for k,(m,n) in Q.items():
        if k[0]=='s': g.setdefault(k[1:3],[]).append((k[3]+.5,max(m,1e-6),n))
    fit(list(g.values()),'compared only within the same intake air (10 F steps) and load (0.1 steps)')
