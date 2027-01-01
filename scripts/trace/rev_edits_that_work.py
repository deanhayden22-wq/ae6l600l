#!/usr/bin/env python3
"""Row 389: every table each ROM revision of the tune changed, 20.8 to 20.19e, and whether the program uses that table (docs/tables-without-effect.md).
Data and axes of every defined table; a changed byte outside them is printed as it is.  Checksum table and boot id bytes named as such."""
import os,re,sys
H=os.path.dirname(os.path.abspath(__file__)); R=os.path.join(H,'..','..'); sys.path[:0]=[H,os.path.join(H,'..')]
import defs
REV='20.8 tiny wrex|20.9 tiny wrex|20.10 tiny wrex|20.11|20.12|20.13|20.14|20.15|20.16|20.17|20.17a|20.18|20.18a|20.19|20.19a|20.19b|20.19c|20.19e'.split('|')
txt=open(os.path.join(R,'docs','tables-without-effect.md')).read(); s1=txt[txt.index('## Never read'):txt.index('## Works, but out of reach')]; DEAD=set()
for l in s1.splitlines():
    if l.startswith('| '):
        for a,b in re.findall(r'`0x([0-9A-F]{6})`(?:\.\.`0x([0-9A-F]{6})`)?',l.split('|')[2]): DEAD|={int(a,16)}|(set(range(int(a,16),int(b,16)+1)) if b else set())
W={'float':4,'uint16':2,'int16':2,'uint8':1,'int8':1,'uint32':4,'int32':4}
T=[]
for t in defs.load().tables:
    if not t.address: continue
    w=W.get(getattr(t.scaling,'storagetype',None) or 'uint8',1); T.append((t.address,t.address+w*t.n_cells,t.name,'',t.address))
    for z in('x_axis','y_axis'):
        x=getattr(t,z); 
        if x is not None and getattr(x,'address',None):
            n=x.n_cells if hasattr(x,'n_cells') else x.elements; T.append((x.address,x.address+W.get(getattr(x.scaling,'storagetype',None) or 'float',4)*n,t.name,' axis',t.address))
load=lambda r:open(os.path.join(R,'rom','AE5L600L 20g rev %s.bin'%r),'rb').read()
if __name__=='__main__':
    tot=dead=0; lost=0
    for a,b in zip(REV,REV[1:]):
        A,B=load(a),load(b); D=[i for i in range(len(A)) if A[i]!=B[i]]; out={}
        for i in D:
            h=[t for t in T if t[0]<=i<t[1]]
            k=(h[0][2]+h[0][3],h[0][4]) if h else ('checksum' if i>=0xFFB80 else 'NO TABLE 0x%05X'%i,0); out[k]=out.get(k,0)+1
        print('%s -> %s: %d bytes'%(a.split()[0],b.split()[0],len(D)))
        for (n,ad),c in sorted(out.items(),key=lambda x:x[0][1]):
            if not ad: lost+=c*(n!='checksum'); print('     %4d  %s'%(c,n)); continue
            x=ad in DEAD; tot+=1; dead+=x; print('     %4d  0x%05X %s%s'%(c,ad,n,'   <- NOT USED' if x else ''))
    print('%d table edits, %d of them in tables the program does not use; %d changed bytes outside every defined table'%(tot,dead,lost))
