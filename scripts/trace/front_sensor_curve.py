#!/usr/bin/env python3
"""Row 509: one cell or all cells of "Front Oxygen Sensor Scaling" changed by 2 %, in the whole program with the engine model of item 480.  The sensor CURRENT [40E0] is fed (from the untouched curve at the true lambda), the program works out lambda itself; the ready byte [5C44] is held at 1.
Cruise 28 g/s until learned, then boost 3300 / 1.5.   front_sensor_curve.py [workers]"""
import os,struct,sys
from multiprocessing import Pool
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_fuel_learning_maf as FL,rom_checksum
T=defs.load().get('Front Oxygen Sensor Scaling'); W=FL.W
def mA(lam,c0=None):
    """current at a true lambda, untouched curve"""
    A=14.7*lam; X,Y=CUR
    if A<=Y[0]: return X[0]
    for i in range(1,11):
        if A<=Y[i]: return X[i-1]+(X[i]-X[i-1])*(A-Y[i-1])/(Y[i]-Y[i-1])
    return X[10]
BASE=W.M.ROMS['20.19e'] if hasattr(W,'M') else __import__('emu_editor_limits').ROMS['20.19e']
CUR=([float(x) for x in T.axes[0].read(BASE)] if T.axes and not isinstance(T.axes[0].read(BASE)[0],str) else None,[float(x) for x in T.read(BASE)])
def edit(cells,f):
    r=bytearray(BASE); w=T.byte_length//T.n_cells
    for i in cells:
        o=T.address+w*i
        if w==4: struct.pack_into('>f',r,o,struct.unpack_from('>f',r,o)[0]*f)
        else: raise SystemExit('cell width %d'%w)
    return bytes(rom_checksum.fix(r))
class Car(FL.Fuel):
    def exhaust(s):
        h=s.e.c.flen[0x653C]; super().exhaust(); s.e.c.flen[0x653C]=0; s.hold(0x5C44,1,1); s.hold(0x40E0,4,FL.bits(mA(s.lam)))
def run(k):
    name,cells,f=k; c=Car.__new__(Car); rom=edit(cells,f) if cells else BASE; W.M_ROM=rom
    import whole_car; R=whole_car.Car.__init__
    def init(s,n,st,**kw): R(s,n,st,rom=rom,force={0x6898:760.,0x689C:760.},**kw)
    whole_car.Car.__init__=init
    try: c.__init__('20.19e',2800,.6)
    finally: whole_car.Car.__init__=R
    c.run(14000); c.flex*=1/c.f(0x7310)/c.out; c.hold(0x6354,4,0); c.run(60000); a=(*c.trims(),c.lam,c.f(0x653C)*14.7); c.go(3300,1.5); c.run(6000); b=(*c.trims(),c.lam,c.f(0x653C)*14.7)
    return name,a,b
if __name__=='__main__':
    print('axis (mA)',[round(x,2) for x in CUR[0]]); print('AFR',[round(x,2) for x in CUR[1]])
    J=[('untouched',(),1.)]+[('cell %d (%.1f) 2 %% higher'%(i,CUR[1][i]),(i,),1.02) for i in range(1,7)]+[('all cells 2 % higher',tuple(range(13)),1.02),('all cells 2 % lower',tuple(range(13)),.98)]
    with Pool(int(sys.argv[1]) if len(sys.argv)>1 else 4) as p:
        for n,a,b in p.imap(run,J,1): print('%-28s cruise AFC %+.1f AFL %+.1f true lambda %.3f shown AFR %.2f | boost AFC %+.1f AFL %+.1f true lambda %.3f shown AFR %.2f'%(n,*a,*b),flush=True)
