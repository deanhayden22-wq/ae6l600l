#!/usr/bin/env python3
"""Look a new tune file over before it is flashed: does it step into a trap this project already knows?

    python scripts/check_tune.py "rom/NEW.bin"                  against 20.19e
    python scripts/check_tune.py "rom/NEW.bin" "rom/OLD.bin"    against another file

Reads only.  TRAP = an edit that does not do what the editor shows, or does harm.  LOOK = fine if you meant it.  Numbers in brackets are items
in docs/corrections.md.  "No trap found" means only that none of THESE traps is in the file; it is not a safety check.  Tests: scripts/trace/emu_check_tune.py (item 547)."""
import os,re,statistics as st,struct,sys
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0,os.path.join(ROOT,'scripts'))
import defs,desc_types as DT,injector_rescale as INJ,rom_checksum
D=defs.load(); PSI=51.71493; ATM=14.4
FEED=((5200,23.1),(5600,19.2),(6000,15.5),(6400,15.3))                 # psi the present injectors feed at 80 F (item 519)
NAMED={0xCBC0D:'boost cut wait byte',0xD2D48:'gear timing factor',0xD2EDC:'IAM knock advance border',0xC3BB0:'MAF Compensation (IAT)',0xD2C9C:'tip-in timing pull step 1',0xD2CA4:'tip-in timing pull step 2',0xD29C4:'cold start retard window'}
SELFTEST=(0xAB6C4,0xAB6D0,0xAB6DC,0xAB70C,0xAB718,0xAB724,0xAB730,0xAB73C,0xAB748,0xABBC8,0xABBE4,0xABC00,0xABC84,0xABCA0,0xABCBC,0xABCD8,0xABCF4,0xABD10)   # records of the torque self-test (item 644)
f4=lambda r,a:struct.unpack_from('>f',r,a)[0]
def grid(r,n):
    t=D.get(n); v=t.read(r); return [float(x) for x in t.x_axis.read(r)],[float(y) for y in t.y_axis.read(r)],v
def flat(v): return [x for e in v for x in flat(e)] if isinstance(v,(list,tuple)) else [v]
def line(P,x):
    for (a,p),(b,q) in zip(P,P[1:]):
        if x<=b: return p+(q-p)*max(0.,x-a)/(b-a)
    return P[-1][1]
def spans():
    """every byte range a definition names, tables and axes"""
    o=[]
    for t in D.tables:
        if t.address and t.byte_length: o.append((t.address,t.address+t.byte_length,t.name))
        for a in t.axes:
            if a.address and a.byte_length: o.append((a.address,a.address+a.byte_length,t.name+' axis'))
    return o
def changed(new,old):
    """names of tables that differ, and changed byte ranges no definition names"""
    diff={i for i in range(len(new)) if new[i]!=old[i] and not rom_checksum.TABLE<=i<rom_checksum.TERMINATOR_AT+12}; names={}; left=set(diff)
    for a,b,n in spans():
        h=diff.intersection(range(a,b))
        if h: names[n]=len(h); left-=h
    for a,n,*_ in INJ.UNDEFINED: left-=set(range(a,a+4*n))
    left-={x for a in NAMED for x in range(a,a+(1 if a==0xCBC0D else 4))}; o=[]
    for i in sorted(left): 
        if o and i-o[-1][1]<=4: o[-1][1]=i
        else: o.append([i,i])
    return names,o
def selftest(new,old):
    """records of the torque self-test whose table, axis or record bytes differ"""
    o=[]
    for a in SELFTEST:
        try: same=DT.read_table(new,a)==DT.read_table(old,a) and new[a:a+28 if DT.is_2d(old,a) else a+12]==old[a:a+28 if DT.is_2d(old,a) else a+12]
        except Exception: same=False
        if not same: o.append(a)
    return o
def dead():
    """addresses listed in docs/tables-without-effect.md"""
    o=set()
    for l in open(os.path.join(ROOT,'docs','tables-without-effect.md'),encoding='utf-8'):
        c=l.split('|')
        if len(c)<5 or '`0x0' not in c[2]: continue
        o|={int(x,16) for x in re.findall(r'0x0[0-9A-F]{5}',c[2])}
        for a,b in re.findall(r'`(0x0[0-9A-F]{5})`\.\.`(0x0[0-9A-F]{5})`',c[2]): o|={t.address for t in D.tables if t.address and int(a,16)<=t.address<=int(b,16)}
    return o
def cells_of(t,r):
    v=t.read(r); a=[x.read(r) for x in t.axes]
    return v if v and isinstance(v[0],list) else [v],a
def spikes(t,r,K=6,part=.03,peak=True):
    """{(row, column): (value, neighbours, x, y, range)} of cells that are a peak or a hole in every direction, over 6 times the usual bend and 3 % of the range (items 687, 698)"""
    v,a=cells_of(t,r); R=len(v); N=len(v[0]); f=lambda s:all(isinstance(x,(int,float)) for x in s)
    if R*N<9: return {}
    XX=YY=None
    for q in a:
        if len(q)==N and XX is None: XX=q
        elif len(q)==R: YY=q
    up=lambda q,n:q if q and f(q) and all(b<c for b,c in zip(q,q[1:])) else range(n)
    X,Y=up(XX,N),up(YY,R)
    al=[x for w in v for x in w]
    if not f(al) or max(al)==min(al): return {}
    rng=max(al)-min(al); dx={}; dy={}
    for j in range(R):
        for i in range(1,N-1): k=(X[i]-X[i-1])/(X[i+1]-X[i-1]); dx[j,i]=v[j][i]-(v[j][i-1]+(v[j][i+1]-v[j][i-1])*k)
    for i in range(N):
        for j in range(1,R-1): k=(Y[j]-Y[j-1])/(Y[j+1]-Y[j-1]); dy[j,i]=v[j][i]-(v[j-1][i]+(v[j+1][i]-v[j-1][i])*k)
    mx=st.median(map(abs,dx.values())) if dx else 0; my=st.median(map(abs,dy.values())) if dy else 0; o={}
    for j in range(R):
        for i in range(N):
            g=[(d[j,i],m) for d,m in((dx,mx),(dy,my)) if (j,i) in d]
            if len(g)<(2 if R>2 and N>2 else 1): continue
            if all(abs(z)>K*m and abs(z)>part*rng for z,m in g) and len({z>0 for z,_ in g})==1:
                # both neighbours on the same side: a spike
                n=[v[j][i-1],v[j][i+1]] if 0<i<N-1 else []; n+=[v[j-1][i],v[j+1][i]] if 0<j<R-1 else []
                if not peak or all(v[j][i]>q for q in n) or all(v[j][i]<q for q in n): o[j,i]=(v[j][i],n,X[i],Y[j],rng)
    return o
def check(new,old):
    """list of (TRAP or LOOK, short key, text)"""
    o=[]; T=lambda k,t:o.append(('TRAP',k,t)); L=lambda k,t:o.append(('LOOK',k,t))
    if len(new)!=rom_checksum.ROM_SIZE: return [('TRAP','size','the file is %d bytes, not 1 MB'%len(new))]
    p=rom_checksum.check(new)[0]
    if p: T('checksum','checksum wrong; the throttle motor stays off at key-on (299): '+'; '.join(p[:2]))
    names,left=changed(new,old); has=lambda n:n in names
    if left: T('unnamed','bytes changed that no definition names: '+', '.join('0x%05X..%05X'%(a,b) for a,b in left[:6])+(' and %d more'%(len(left)-6) if len(left)>6 else ''))
    q=selftest(new,old)
    if q: T('selftest','questions of the torque self-test changed: P0606 and a fuel cut within a second (644). Put them back: records '+', '.join('0x%06X'%a for a in q))
    for t in D.tables:
        for a in t.axes if t.address else ():
            try: v=[float(x) for x in a.read(new)]
            except Exception: continue
            if len(v)>2 and v[0]<v[-1] and any(q<p for p,q in zip(v,v[1:])): T('axis','an axis of "%s" goes down somewhere; lookups there are wrong'%t.name); break
    sheet={n for n,_ in INJ.SCALE_DATA} if has('Cranking Fuel Injector Pulse Width A (ECT)') else set(); di=dead(); w=[t.name for t in D.tables if t.address in di and has(t.name) and not t.name.startswith('Requested Torque') and t.name not in sheet]
    if w: T('dead','edited, but these do nothing in this tune (417, tables-without-effect.md): '+', '.join(w))
    # boost
    X,Y,tb=grid(new,'Target Boost_'); atm=ATM; full=[i for i,x in enumerate(X) if x>=340]; hi=max(max(v) for v in tb); lim=D.get('Manifold Pressure Sensor Limits (CEL)').read(new); m=D.get('Manifold Pressure Sensor Scaling_'); mm=lambda v:(v*f4(new,0xD8AD8)+f4(new,0xD8ADC))/PSI-atm
    p0108=mm(flat(lim)[0]); wait=(new[0xD8A39]+1)*.064; BX,BY,bv=grid(new,'Boost Limit (Fuel Cut)_'); ic=min(range(len(BX)),key=lambda i:abs(BX[i]-atm)); cut=min(v[ic] for y,v in zip(BY,bv) if y>=2400)-atm; cw=new[0xCBC0D]*.032
    if hi>p0108-2: T('p0108','highest boost target %.1f psi, P0108 comes at %.1f psi after %.2f s and takes the wastegate duty to 0 (358, 478); leave about 2 psi'%(hi,p0108,wait))
    if cut>p0108 or (cw>wait and cut>p0108-3): T('cut','the boost fuel cut (%.1f psi, %.2f s) above about 2300 rpm cannot act before P0108 (%.1f psi, %.2f s) (418, 517)'%(cut,cw,p0108,wait))
    elif cw>.3: L('cutwait','the boost fuel cut waits %.2f s; a stuck wastegate makes 13 psi more in half a second (544)'%cw)
    gate=flat(D.get('TD Activation Thresholds (Target Boost)_').read(new)); g=max(gate) if max(gate)<60 else max(gate)/PSI; low=[(y,tb[j][i]) for j,y in enumerate(Y) for i in full if 2800<=y<=6000 and 5<tb[j][i]<g+.5]
    if low: T('lowtarget','boost target %.1f psi at %d rpm is under the %.1f psi from which the boost correction works; that gives MORE boost, 18 to 22 psi (515, 530)'%(low[0][1],low[0][0],g))
    _,_,md=grid(new,'Max Wastegate Duty_'); cap=f4(new,0x14004)
    if max(flat(md))>cap+.05:
        n=sum(x>cap+.05 for x in flat(md)); q=sum(x>cap+.05 for x in flat(grid(old,'Max Wastegate Duty_')[2])); (T if n!=q else L)('duty','%d cells of Max Wastegate Duty are over %.0f and act as %.0f (126)%s'%(n,cap,cap,'' if n!=q else '; same as before'))
    flow=f4(new,0xCBE0C)/4916.; over=[]
    for r,p in FEED:
        t=max(line([(y,tb[j][i]) for j,y in enumerate(Y)],r) for i in full); q=(p+ATM)/flow-ATM
        if t>q+.3: over.append('%d rpm %.1f against %.1f'%(r,t,q))
    if over: T('feed','boost target over what the injectors feed at 80 F air, colder is worse (519, 546), psi: '+', '.join(over))
    if has('Target Boost_') and not(has('Max Wastegate Duty_') or has('Initial Wastegate Duty_')): L('dutywith','Target Boost changed, duty tables not; boost follows mostly the duty (515, 530)')
    for n,lim_ in(('Target Boost_',.5),('Max Wastegate Duty_',3.),('Initial Wastegate Duty_',3.)):
        X1,Y1,vn=grid(new,n); vo=grid(old,n)[2]; i,j=[min(range(len(X1)),key=lambda q:abs(X1[q]-x)) for x in(350,360)]
        q=[y for r,y in enumerate(Y1) if 2800<=y<=6000 and abs((vn[r][j]-vn[r][i])-(vo[r][j]-vo[r][i]))>=lim_ and (vn[r][j]!=vo[r][j])!=(vn[r][i]!=vo[r][i])]
        if q: L('column','"%s" edited in only one of the columns 350 and 360 at %s rpm; a full pull in 3rd reads 360, in 4th 350, so the gears will differ (553)'%(n,', '.join('%d'%y for y in q)))
    # timing
    P,R='Base Timing Primary %s','Base Timing Reference %s (AVCS related)'
    for c in('Cruise','Non-Cruise'):
        a,z,ao=[flat(D.get(n).read(r)) for n,r in((P%c,new),(R%c,new),(P%c,old))]; up=sum(x>q+.05 and x>y+.05 for x,y,q in zip(a,z,ao))
        if up: T('twin','"%s" raised in %d cells above its "Reference" twin; the twin is the upper limit (127, 537)'%(P%c,up))
    pr=[(n,flat(D.get(n).read(new)),flat(D.get(n).read(old))) for n in(P%'Cruise',P%'Non-Cruise',R%'Cruise',R%'Non-Cruise')]; odd=[i for i in range(len(pr[0][1])) if max(v[i] for _,v,_ in pr)-min(v[i] for _,v,_ in pr)>.05 and max(o[i] for _,_,o in pr)-min(o[i] for _,_,o in pr)<=.05]
    if odd: L('fourmaps','%d cells were the same in the four base timing maps and are not any more; changed: %s (127, 590)'%(len(odd),', '.join('%s %d'%(n.replace('Base Timing ',''),sum(abs(x-y)>.05 for x,y in zip(v,o))) for n,v,o in pr)))
    ca=[D.get('Intake Cam Advance Angle %s (AVCS)'%c) for c in('Cruise','Non-Cruise')]; cn,co=[[flat(t.read(r)) for t in ca] for r in(new,old)]; odd=sum(abs(x-y)>.1 and abs(u-v)<=.1 for x,y,u,v in zip(*cn,*co))
    if odd: L('twocams','%d cells were the same in the Cruise and Non-Cruise cam maps and are not any more (127, 590)'%odd)
    ge=[flat(D.get('Gear Determination Thresholds '+c).read(new)) for c in 'ABC']
    if ge[0]!=ge[1] or ge[0]!=ge[2]: L('gears','Gear Determination Thresholds A, B and C differ; keep them alike (153, 585)')
    ck,nk=[D.get('Knock Correction Advance Max '+c) for c in('Cruise','Non-Cruise')]
    if flat(ck.read(new))==flat(nk.read(new)) and flat(ck.y_axis.read(new))!=flat(nk.y_axis.read(new)): L('oldbase','Knock Correction Advance Max has two different rpm axes again: this file was built on the 20.19e of 22 November or older, not on the one in rom/ (128, 580)')
    LD,RP,ka=grid(new,'Knock Correction Advance Max Non-Cruise'); kb=f4(new,0xD2EDC); kb=kb if 0<kb<20 else 3.8; n=sum(ka[j][i]<kb for j,y in enumerate(RP) for i,x in enumerate(LD) if x>=1.19 and 2000<=y<=6000)
    if n: T('iam','%d cells of Knock Correction Advance Max at load 1.2 and up are under %.1f deg; IAM does not work there (537)'%(n,kb))
    gf=f4(new,0xD2D48)
    if gf>0: T('geartiming','factor 0x0D2D48 is %.2f: the per-gear timing tables now ADD timing (297, 524)'%gf)
    # torque request
    sp=D.get('Requested Torque (Accelerator Pedal) SI-DRIVE Sport').read(new)
    if any(D.get('Requested Torque (Accelerator Pedal) SI-DRIVE '+n).read(new)!=sp for n in('Sport Sharp','Intelligent')): T('sidrive','the three SI-DRIVE pedal maps differ; only Sport is used (120)')
    if D.get('Requested Torque Limit A (Per Gear/Engine Speed)').read(new)!=D.get('Requested Torque Limit B (Per Gear/Engine Speed)').read(new): T('limitab','Requested Torque Limit A and B differ; only A is used (120)')
    z=[(y,x) for y,v in zip(grid(new,'Requested Torque (Accelerator Pedal) SI-DRIVE Sport')[1],sp) for x in v[2:] if x<=0]
    if z: T('zero','torque request 0 past the first pedal columns at %d rpm (385)'%z[0][0])
    la=D.get('Requested Torque Limit A (Per Gear/Engine Speed)').read(new)
    if min(la[3])<X[-1]: L('gear4','Limit A in 4th gear is %d, so the last boost and duty column (%d) is never used there (436)'%(min(la[3]),X[-1]))
    # rev limit, fuel
    a=[f4(new,x) for x in(0xCC500,0xCC504,0xCC510,0xCC514)]
    if a[0]!=a[2] or a[1]!=a[3]: T('rev','rev limit %g / %g and its second stage %g / %g differ; the lower one counts (108)'%tuple(a))
    if a[1]>=a[0]: T('revorder','rev limit resume %g is not under the cut %g'%(a[1],a[0]))
    if new[0xCBC62]!=old[0xCBC62]: L('cldelay','CL to OL Delay changed from %d to %d: above 0 the delay tables, asleep until now, come back to life (417)'%(old[0xCBC62],new[0xCBC62]))
    mf=[x for x in flat(D.get('MAF Sensor Scaling').read(new))]
    if any(q<p for p,q in zip(mf,mf[1:])): T('maf','the airflow curve goes down somewhere')
    if has('MAF Sensor Scaling') and any(has(P%c) for c in('Cruise','Non-Cruise')): L('maftiming','airflow curve and base timing changed together; the curve moves the load at which timing applies (540)')
    LX,LY,ol=grid(new,'Primary Open Loop Fueling (KCA Alternate Mode)'); w=[(y,x,ol[j][i]) for j,y in enumerate(LY) for i,x in enumerate(LX) if x>=2. and 2400<=y<=6700 and ol[j][i]>12.5]
    if w: T('lean','open loop mixture %.1f at %d rpm, load %.1f'%(w[0][2],w[0][0],w[0][1]))
    # injectors: the flow number against everything that must move with it
    k=f4(new,0xCBE0C)/f4(old,0xCBE0C); late=[]
    def moved(a,b,want): return all(abs(p-q*want)<=max(.03*abs(q*want),.003) for p,q in zip(a,b))
    tn=lambda n:D.get(n)
    for n,_ in INJ.SCALE_DATA:
        if not moved(flat(tn(n).read(new)),flat(tn(n).read(old)),k): late.append(n)
    for n,ax in INJ.SCALE_AXIS:
        if not moved(flat(tn(n).x_axis.read(new)),flat(tn(n).x_axis.read(old)),k): late.append(n+' axis')
    for a,n,how,_ in INJ.UNDEFINED:
        if not moved([f4(new,a+4*i) for i in range(n)],[f4(old,a+4*i) for i in range(n)],k if how=='k' else 1/k): late.append('0x%06X'%a)
    if abs(k-1)>.01:
        if late: T('injectors','Injector Flow Scaling changed by x%.3f, but these did not move with it (518): '%k+', '.join(late))
        if not has('Injector Latency_'): T('deadtime','new injector flow, but the dead time table is unchanged (518)')
    else:
        m=[n for n,_ in INJ.SCALE_DATA if has(n) and not n.startswith('Throttle Tip-in')]+[n+' axis' for n,ax in INJ.SCALE_AXIS if flat(tn(n).x_axis.read(new))!=flat(tn(n).x_axis.read(old))]+['0x%06X'%a for a,n,*_ in INJ.UNDEFINED if new[a:a+4*n]!=old[a:a+4*n]]
        if len(m)>2: T('halfswap','tables that belong to an injector swap changed, but Injector Flow Scaling did not (518): '+', '.join(m))
    dt=tn('Injector Latency_').read(new)
    if has('Injector Latency_'):
        if any(r!=dt[0] for r in dt[1:]): T('deadrows','the three rows of Injector Latency_ are no longer the same; fill in all three')
        if any(q>=p for r in dt for p,q in zip(r,r[1:])): T('deadshape','dead time does not fall with rising battery voltage in every step')
        do=flat(tn('Injector Latency_').read(old))[3]; d1=dt[0][3]
        if abs(d1-do)>.3 and not abs(k-1)>.01: T('deadbig','dead time at 14 V goes from %.2f to %.2f ms with the same injector flow; 0.3 ms wrong is a cold start at lambda 1.2 (554)'%(do,d1))
        if not .3<=d1<=1.6: T('deadsize','dead time %.2f ms at 14 V; 0.3 to 1.6 is normal. Microseconds typed in?'%d1)
    for t in D.tables:
        if not t.address or t.n_cells<9 or new[t.address:t.address+t.byte_length]==old[t.address:t.address+t.byte_length]: continue
        try: q,z=spikes(t,new),spikes(t,old)
        except Exception: continue
        was=cells_of(t,old)[0]
        for p,(v,nb,x,y,_) in q.items():
            if p not in z and v!=was[p[0]][p[1]]: L('oddcell','%s: cell %.4g / %.4g holds %.3g between %s. Typing error? (687, 698)'%(t.name,x,y,v,', '.join('%.3g'%k for k in nb)))
    return o
def main():
    a=sys.argv[1:]
    if not a or a[0] in('-h','--help'): print(__doc__); return 2
    new=open(a[0],'rb').read(); op=a[1] if len(a)>1 else os.path.join(ROOT,'rom','AE5L600L 20g rev 20.19e.bin'); old=open(op,'rb').read(); print('new:',a[0]); print('against:',op)
    if len(new)==len(old):
        n,_=changed(new,old); print('tables changed: '+(', '.join(sorted(n)) or 'none'))
    R=check(new,old)
    for lv in('TRAP','LOOK'):
        for l,k,t in R:
            if l==lv: print('%s  %-11s %s'%(l,k,t))
    print('%d trap(s), %d to look at'%(sum(l=='TRAP' for l,*_ in R),sum(l=='LOOK' for l,*_ in R)) if R else 'No trap found.'); return 0
if __name__=='__main__': sys.exit(main())
