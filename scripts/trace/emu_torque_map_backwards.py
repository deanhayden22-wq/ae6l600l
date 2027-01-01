"""Item 385: the torque request turned back into a pedal opening, and how long the request lags the pedal.  Runs the real code."""
import sys; sys.path[:0]=['scripts/trace','scripts']
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T, struct
REC=0xAF2D4
def rd(rom):
    w=lambda a:struct.unpack('>I',rom[a:a+4])[0]
    nx,ny=struct.unpack('>HH',rom[REC:REC+4]); X=struct.unpack(f'>{nx}f',rom[w(REC+4):w(REC+4)+4*nx]); Y=struct.unpack(f'>{ny}f',rom[w(REC+8):w(REC+8)+4*ny]); return X,Y,w(REC+12)
def run(rom,ped,rpm,cap=None):
    e=mk(rom); e.steps=0; e.call(0xBE8E4,regs={4:REC},fregs={4:ped,5:rpm}); q=e.fr(0)
    if cap is not None: q=min(q,cap)
    e.write(A(0x8574),4,T.f2b(q)); e.write(A(0x85A0),4,T.f2b(rpm)); e.write(A(0x65C5),1,1)
    e.stub(0x717B2,r0=0)
    e.steps=0; e.call(0xBD68C,regs={4:0})
    for _ in range(4): e.steps=0; e.call(0x4FBE0)
    return round(q,1), round(T.b2f(e.read(A(0x8584),4)),2), e.read(A(0x85D7),1)

def drive(rom,p0,p1,rpm,gear,kmh,n=400,clutch=0,mask=None):
    """8 ms passes of the real chain stages: pedal p0 held, then p1.  Returns the list of [85E4] after the step."""
    e=mk(rom); e.stub(0x717B2,r0=0); e.steps=0
    W=lambda a,s,v:e.write(A(a),s,v)
    q=[]
    for p in (p0,p1): e.steps=0; e.call(0xBE8E4,regs={4:REC},fregs={4:p,5:rpm}); q.append(e.fr(0))
    W(0x65C5,1,1); W(0x6624,4,T.f2b(rpm)); W(0x85A0,4,T.f2b(rpm)); W(0x65FC,4,T.f2b(kmh)); W(0x6810,1,gear); W(0x65D0,1,clutch)
    out=[]
    for k in range(600+n):
        v=q[0] if k<600 else q[1]
        W(0x8570,4,T.f2b(v)); W(0x8574,4,T.f2b(v))
        for f in (0x4F6E8,0xBC728,0xBC87C,0x4F9D8,0xBD68C): e.steps=0; e.call(f,regs={4:0})
        if k>=600: out.append(T.b2f(e.read(A(0x85E4),4)))
        if k>=600 and abs(out[-1]-q[1])<.05: break
    return q,out
def job(a): q,o=drive(*a[1:]) if a[0] is None else drive(BINS[a[0]],*a[1:]); return a,(round(q[0]),round(q[1]),len(o)*8,[round(x,1) for x in o[:3]])

def scan(n):
    r = BINS[n]; X, Y, d = rd(r)
    return n, [(p / 2, int(y)) for y in Y for p in range(1, 30) if run(r, p / 2, y)[2]]
if __name__ == '__main__':
    from multiprocessing import Pool
    ok = []
    def T_(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    r = {q: run(C, *q) for q in ((60, 3000), (60, 1000), (100, 6400), (100, 3000))}
    T_('P1', r[60, 3000][1] == 60 and r[60, 1000][1] == 52 and 16 < r[100, 6400][1] < 18, f'20.19c (pedal, rpm) -> (torque, pedal worked back, released flag) {r}')
    with Pool(3) as p:
        z = dict(p.map(scan, BINS)); T_('P2', not any(z.values()), f'pedal 0.5 to 14.5 %, every engine speed of the map, flag "released" set: {z}')
        b = bytearray(C); X, Y, d = rd(C)
        for i in (1, 2):
            for j in range(17): b[d + 2 * (j * 15 + i):d + 2 * (j * 15 + i) + 2] = b'\0\0'
        t = {q: run(bytes(b), q, 3000)[2] for q in (1, 5, 8, 9)}
        T_('P3', t == {1: 1, 5: 1, 8: 1, 9: 0}, f'the same with the 0.5 and 8 % columns set to 0: flag {t}')
        L = {rpm: p.apply_async(job, (('20.19c', 100, 0, rpm, 3, 60.),)) for rpm in (1500., 2000., 2500., 3000., 4000., 6000.)}
        U = {(a, g): p.apply_async(job, (('20.19c', 0, a, 2500., g, 60.),)) for a in (16.5, 100) for g in (1, 3, 5)}
        c = p.apply_async(job, (('20.19c', 100, 0, 2500., 3, 60., 400, 1),)); st = p.apply_async(job, (('stock', 100, 0, 2500., 3, 60.),))
        L = {k: v.get()[1][2] for k, v in L.items()}; U = {k: v.get()[1][2] for k, v in U.items()}; c = c.get()[1][2]; st = st.get()[1][2]
    T_('P4', all(300 < v < 1300 for v in L.values()), f'pedal 100 % -> 0, gear 3, ms until the request is 0, by rpm: {L}')
    T_('P5', c == 8 and st == L[2500.], f'2500 rpm with byte [65D0] = 1: {c} ms; stock without it: {st} ms')
    T_('P6', all(U[16.5, g] > U[100, g] for g in (1, 3, 5)) and max(U.values()) <= 110, f'(pedal 0 -> x %, gear byte), 2500 rpm, ms until the request is there: {U}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
