#!/usr/bin/env python3
"""Row 386: every ECU column of logs/logcfg.txt, sent by the ROM's own logger routine (table 0x06423C) from a known value in its cell and turned into the log's number with the formula of logcfg.txt.
Gives step, lowest and highest value of each column and its slope against the cell.  RAM columns (0xFF....) are read straight: same value, full resolution."""
import os,re,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]; os.chdir(os.path.join(H,'..','..'))
import emu_ssm_ids as E
def cfg():
    o=[]; d={}
    for l in open('logs/logcfg.txt',errors='replace'):
        m=re.match(r'\s*(\w+)\s*=\s*(.*?)\s*$',l.split(';')[0]) if not l.startswith(';') else None
        if not m: continue
        k,v=m.groups()
        if k=='paramname': d={'name':v}; o.append(d)
        elif k in('type','conditionrpn','action'): d={} if k=='type' else d
        else: d[k]=v
    return [x for x in o if x.get('paramid','').startswith('0x')]
def rpn(s,x):
    st=[]
    for t in s.split(','):
        t=t.strip()
        if t in '+-*/': b=st.pop(); a=st.pop(); st.append({'+':a+b,'-':a-b,'*':a*b,'/':a/b if b else float('inf')}[t])
        else: st.append(float(x) if t=='x' else float(t))
    return st[-1]
fb=lambda v:struct.unpack('>I',struct.pack('>f',v))[0]
if __name__=='__main__':
    print('column | id | cell | step | lowest and highest it can show | log number per unit of the cell'); ok=[]; G={}
    for d in cfg():
        i=int(d['paramid'],16); f=lambda x:rpn(d['scalingrpn'],x)
        if i>=0xFF0000: print('   %-11s | RAM    | [%04X] | %s | read straight'%(d['name'],i&0xFFFF,'float' if d.get('isfloat') else '%s bit, step %.4g'%(d.get('databits','8'),abs(f(1001)-f(1000)) if d['name']!='FFB' else abs(f(2049)-f(2048))))); continue
        _,seen,conv=E.run(i); p,n=seen[0]; w=d.get('databits')=='16'; top=65535 if w else 255
        def log(v):
            c={(p,n):fb(v) if n==4 else int(v)}
            r=E.run(i,c,stub=False)[0]
            return f(r*256+E.run(i+1,c,stub=False)[0] if w else r)
        if n==2: a,b=12000,30000
        elif conv: st,of=E.measured(i,seen,conv[0],None)[1:] if n==4 else conv[0][1:]; a,b=of+st*int(top*.3+.5)+st*.01,of+st*int(top*.6+.5)+st*.01
        else: a,b=60,120
        s=(log(b)-log(a))/(b-a); G[d['name']]=s; lo,hi=sorted((f(0),f(top))); print('   %-11s | 0x%03X  | [%04X] | %.3g | %.5g to %.5g | %.5g'%(d['name'],i,p,abs(f(1)-f(0)),lo,hi,s))
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t)
    near=lambda a,b:abs(a/b-1)<.02
    say('C1',all(near(G[k],v) for k,v in {'RPM':1,'MAF':1,'Timing':1,'Accelerator':1,'wgdc':1,'FLKC':1,'IAM':1,'avcs':1,'AFC':100,'AFL':100,'AFR':14.7,'MPH':.6214,'IAT':1.8,'ECT':1.8,'MAP':.01934,'ATM(psi)':.01934,'IPW':.001}.items()),'these columns show their cell one to one in the unit of the log')
    say('C2',near(G['Throttle'],1.25),'Throttle shows %.3f times the plate angle of [62D4]'%G['Throttle']); print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
