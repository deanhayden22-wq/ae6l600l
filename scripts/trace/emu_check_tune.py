#!/usr/bin/env python3
"""Row 360: does scripts/check_tune.py see every trap it claims to know?  Each test makes a copy of 20.19e in memory with one bad edit, as ECUFlash would write it, and wants that trap, new against the untouched file, and no other new one.
Then harmless edits that must stay quiet, the repaired setups of items 517, 519, 537 and 543, and every tune file in rom/."""
import glob,os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import check_tune as C,defs,rom_checksum,emu_editor_limits as M
from emu_full_pedal_limits import cells
import emu_injector_swap_whole_program as SW,emu_boost_cut_that_works as BC
D=C.D; BASE=M.ROMS['20.19e']; fix=lambda r:bytes(rom_checksum.fix(r))
def put(r,a,v): struct.pack_into('>f',r,a,v)
def ed(f):
    r=bytearray(BASE); f(r); return fix(r)
def tab(n,f):
    """f(x, y, value) -> new displayed value, for a table with two axes"""
    def g(r):
        t=D.get(n); X,Y,v=C.grid(r,n); w=t.byte_length//t.n_cells; raw=t.read_raw(r); P=[(raw[j][i],v[j][i]) for j in range(len(Y)) for i in range(len(X))]; a,b=min(P,key=lambda q:q[1]),max(P,key=lambda q:q[1]); k=(b[1]-a[1])/(b[0]-a[0])
        for j,y in enumerate(Y):
            for i,x in enumerate(X):
                q=f(x,y,v[j][i])
                if q!=v[j][i]:
                    o=t.address+w*(j*len(X)+i); z=raw[j][i]+(q-v[j][i])/k
                    if w==4: put(r,o,z)
                    else: r[o:o+w]=max(0,min(256**w-1,round(z))).to_bytes(w,'big')
    return ed(g)
def byte(a,v): return ed(lambda r:r.__setitem__(a,v))
def num(*q): return ed(lambda r:[put(r,a,v) for a,v in q])
def lat(r,f):
    t=D.get('Injector Latency_')
    for j,z in enumerate(t.read(BASE)):
        for i,v in enumerate(z): struct.pack_into('>H',r,t.address+2*(5*j+i),round(f(v,i,j)/.00025))
TIP=D.get('Throttle Tip-in Enrichment B').address+1
SPORT='Requested Torque (Accelerator Pedal) SI-DRIVE Sport'
BAD={'checksum':bytes(BASE[:TIP])+bytes([BASE[TIP]^1])+bytes(BASE[TIP+1:]),
 'unnamed':byte(0x31000,BASE[0x31000]^1),
 'axis':ed(lambda r:put(r,D.get('MAF Sensor Scaling').axes[0].address+40,.1)),
 'dead':tab('Primary Open Loop Fueling (KCA Additive B High)',lambda x,y,v:v-.5 if x>2 else v),
 'p0108':tab('Target Boost_',lambda x,y,v:21. if x>=340 and 3600<=y<=4400 else v),
 'lowtarget':tab('Target Boost_',lambda x,y,v:min(v,11.) if x>=300 else v),
 'duty':tab('Max Wastegate Duty_',lambda x,y,v:90. if x>=340 and 3600<=y<=4400 else v),
 'twin':tab('Base Timing Primary Non-Cruise',lambda x,y,v:v+3 if x>2 and y>3000 else v),
 'iam':tab('Knock Correction Advance Max Non-Cruise',lambda x,y,v:v-2 if x>2 and 2600<=y<=4400 else v),
 'geartiming':num((0xD2D48,1.)),
 'sidrive':tab(SPORT,lambda x,y,v:v-20 if x>=100 and 3000<y<6000 else v),
 'limitab':tab('Requested Torque Limit A (Per Gear/Engine Speed)',lambda x,y,v:400. if y>=4 else v),
 'rev':num((0xCC500,6900.),(0xCC504,6880.)),
 'revorder':num((0xCC504,6750.),(0xCC514,6750.)),
 'cldelay':byte(0xCBC62,2),
 'maf':ed(lambda r:put(r,0xD8C9C+4*30,1.)),
 'lean':tab('Primary Open Loop Fueling (KCA Alternate Mode)',lambda x,y,v:13.2 if x>2.5 and 3500<y<4500 else v),
 'injectors':num((0xCBE0C,4916*.55067)),
 'zero':None,
 'column':tab('Target Boost_',lambda x,y,v:v-2 if x==360 and 3600<=y<=5200 else v),
 'deadrows':ed(lambda r:lat(r,lambda v,i,j:v+.1 if j==0 else v)),
 'deadshape':ed(lambda r:lat(r,lambda v,i,j:1.2 if i==3 else v)),
 'deadbig':ed(lambda r:lat(r,lambda v,i,j:v+.35)),
 'deadsize':ed(lambda r:lat(r,lambda v,i,j:v*.25)),
 'halfswap':None,'selftest':None}
def quest(a):
    """one self-test table of item 644 with its largest cell a tenth higher"""
    import emu_undefined_tables_lever as L
    def g(r):
        for p,b in L.raised(BASE,a): r[p:p+len(b)]=b
    return ed(g)
BAD['selftest']=quest(0xAB73C)
def half():
    r=bytearray(SW.swap('f124')); r[0xCBE0C:0xCBE10]=BASE[0xCBE0C:0xCBE10]; t=D.get('Injector Latency_'); r[t.address:t.address+30]=BASE[t.address:t.address+30]; return fix(r)
BAD['halfswap']=half()
def three(r):
    for n in('Sport','Sport Sharp','Intelligent'):
        t=D.get('Requested Torque (Accelerator Pedal) SI-DRIVE '+n); w=t.byte_length//t.n_cells; r[t.address+w*(15*3+9):t.address+w*(15*3+10)]=bytes(w)
BAD['zero']=ed(three)
BAD['oddcell']=tab('Target Boost_',lambda x,y,v:v-4 if x==300 and y==4000 else v)   # 4 psi too low in one cell, as a typing error would be
ALSO={'oddcell':{'dutywith'},'maf':{'oddcell'},'zero':{'oddcell'},'twin':{'fourmaps'},'injectors':{'deadtime','feed'},'p0108':{'dutywith','feed'},'lowtarget':{'dutywith'},'column':{'dutywith'},'deadsize':{'deadbig'},'deadshape':{'deadbig'},'selftest':{'unnamed'}}
def four(r=None):
    a=bytearray(BASE)
    for n in('Primary Cruise','Primary Non-Cruise','Reference Cruise (AVCS related)','Reference Non-Cruise (AVCS related)'):
        b=tab('Base Timing '+n,lambda x,y,v:v-2 if x>2 else v); t=D.get('Base Timing '+n); a[t.address:t.address+t.byte_length]=b[t.address:t.address+t.byte_length]
    return fix(a)
GOOD={'2 deg less base timing over load 2, all four maps':four(),
 '1 deg less knock advance':tab('Knock Correction Advance Max Non-Cruise',lambda x,y,v:v-1 if x>2 else v),
 'rev limit 6500 in both stages':num((0xCC500,6500.),(0xCC504,6480.),(0xCC510,6500.),(0xCC514,6480.)),
 '0.05 ms on the dead time':ed(lambda r:lat(r,lambda v,i,j:v+.05)),
 '2 psi less in 350 and 360':tab('Max Wastegate Duty_',lambda x,y,v:v-4 if x>=350 and 3600<=y<=5200 else v),
 'a tip-in cell':ed(lambda r:r.__setitem__(D.get('Throttle Tip-in Enrichment B').address+1,r[D.get('Throttle Tip-in Enrichment B').address+1]^1))}
REPAIRED={'boost cut 21 psi, wait 5 (517)':('cut',BC.make(21,5)),
 'target the injectors can feed (519)':('feed',tab('Target Boost_',lambda x,y,v:min(v,C.line(C.FEED,y)-.5) if y>=5600 else v))}
if __name__=='__main__':
    b={k for _,k,_ in C.check(BASE,BASE)}; print('20.19e itself:',sorted(b)); ok=[]
    def say(n,c,t): ok.append(bool(c)); print(n,'PASS' if c else 'FAIL',t,flush=True)
    miss=[]; extra={}
    for k,r in BAD.items():
        g=C.check(r,BASE); n={x for _,x,_ in g}; text=' / '.join(t for _,x,t in g if x==k); print('   %-11s %s'%(k,text[:170] or 'NOT SEEN'))
        if k not in n or (k in b and 'same as before' in text): miss.append(k)
        e=n-b-{k}-ALSO.get(k,set())
        if e: extra[k]=e
    say('C1',not miss,'%d bad edits, each seen; missed: %s'%(len(BAD),miss)); say('C2',not extra,'no other trap named for them: %s'%extra)
    q={k:{x for _,x,_ in C.check(r,BASE)}-b for k,r in GOOD.items()}; say('C3',not any(q.values()),'%d harmless edits stay quiet %s'%(len(GOOD),{k:v for k,v in q.items() if v}))
    z={n:(k in b,k in {x for _,x,_ in C.check(r,BASE)}) for n,(k,r) in REPAIRED.items()}; say('C4',all(v==(True,False) for v in z.values()),'repaired setups lose their trap: %s'%z)
    sw=fix(bytearray(SW.swap('f124'))); w={x:t for _,x,t in C.check(sw,BASE)}; say('C5','injectors' not in w and 'deadtime' in w and 'feed' not in w and 'dead' not in w,'whole 1000 cc worksheet: nothing forgotten, only the dead time is asked for, target within reach')
    R={os.path.basename(f)[:-4].replace('AE5L600L 20g ',''):[k for l,k,_ in C.check(open(f,'rb').read(),BASE) if l=='TRAP'] for f in sorted(glob.glob(os.path.join(C.ROOT,'rom','AE5*.bin')))}
    for k,v in R.items(): print('   rev',k,v)
    say('C6',all('checksum' not in v and 'axis' not in v and 'maf' not in v for v in R.values()),'%d tune files read, no checksum, axis or airflow curve trap in any'%len(R))
    mi=['0x%06X'%a for a in C.SELFTEST if 'selftest' not in {k for _,k,_ in C.check(quest(a),BASE)}]; say('C7',not mi,'each of the %d self-test tables (item 644) is seen when changed; missed: %s'%(len(C.SELFTEST),mi))
    u=[k for k,v in R.items() if 'selftest' in v]; g={k:v for k,v in R.items() if '20.19g' in k or '20.19f' in k}; say('C8',not u and all('unnamed' not in v for v in g.values()),'no tune file changes them; 20.19f and 20.19g give no false alarm for unnamed bytes: %s'%g)
    print('ALL PASS' if all(ok) else 'FAIL',len(ok)); sys.exit(not all(ok))
