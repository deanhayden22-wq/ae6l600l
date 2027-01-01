#!/usr/bin/env python3
"""Row 313: which of the 35 learned knock (FLKC) cells the driving visits, from the 20.19c / 20.19e raw logs (logs not in the repo; path in L).
Bands and hysteresis as the ECU picks them (0x0461D2, item 41): rpm axis 0x0D2F0C, load axis 0x0D2F28; load is 60 MAF / rpm."""
import csv,glob,os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_editor_limits as M
L='/home/dean/personal/ae6l600l/logs/'; f=lambda r,a,n=1:struct.unpack('>%df'%n,r[a:a+4*n])
def cal(n): r=M.ROMS[n]; return f(r,0xD2F0C,6),f(r,0xD2F28,4),f(r,0xD2F24)[0],f(r,0xD2F38)[0]
def band(ax,h,x,was):
    b=sum(x>=v for v in ax)
    return b+1 if was is not None and b<was and x>=ax[b]-h else b
def count(n):
    R,X,hr,hl=cal(n); seen=set(); T={}; P={}; S={}; K={}; tot=0
    for q in sorted(glob.glob(L+f'*{n}*/log0*.csv')):
        br=bl=None; pf=None
        for r in csv.DictReader(open(q,errors='replace')):
            try: t,rpm,maf,ect,fl,fb,tq=(float(r[k]) for k in('time','RPM','MAF','ECT','FLKC','FBKC','RQTQ'))
            except Exception: continue
            if rpm<500 or (t,rpm,maf) in seen: continue
            seen.add((t,rpm,maf)); ld=60*maf/rpm; br=band(R,hr,rpm,br); bl=band(X,hl,ld,bl); c=(br,bl); tot+=1; T[c]=T.get(c,0)+1
            if tq>335: P[c]=P.get(c,0)+1
            if fl<0: S[c]=S.get(c,0)+1
            if pf is not None and pf[0]==c and fl<pf[1]: K[c]=K.get(c,0)+1
            pf=(c,fl)
    return R,X,T,P,S,K,tot
def show(n,d,t,scale,fm):
    R,X=cal(n)[:2]; print(t); e=['under %.2f'%X[0]]+['%.2f..%.2f'%(X[i],X[i+1]) for i in range(3)]+['over %.2f'%X[3]]; print('   rpm \\ load   ',*['%11s'%x for x in e])
    for i in range(7): print('   %-13s'%('under %d'%R[0] if i==0 else 'over %d'%R[5] if i==6 else '%d..%d'%(R[i-1],R[i])),*['%11s'%((fm%(d.get((i,j),0)*scale)) if d.get((i,j)) else '-') for j in range(5)])
if __name__=='__main__':
    for n in('20.19c','20.19e'):
        R,X,T,P,S,K,tot=count(n); print(n,tot,'samples = %.1f h'%(tot/90000)); show(n,T,'  share of all driving, %',100/tot,'%.2f'); show(n,P,'  seconds with torque request over 335',.04,'%.1f'); show(n,K,'  times the logged FLKC went down while in the cell',1,'%d'); show(n,S,'  samples (25 a second) with FLKC below 0 in the log',1,'%d')
