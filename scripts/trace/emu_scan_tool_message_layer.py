"""Item 387: the message layer between the CAN driver and the scan-tool services, on a model bus.  Runs the real code."""
import sys; sys.path[:0]=['scripts/trace','scripts']
from emu_torque_self_tests import A, BINS, C, mk
FR=0xFFFFF430; TPM=4000
class Bus:
    """t in ms.  tool(frame, t) is called for each frame the ECU sends and returns [(delay ms, frame), ...]."""
    def __init__(s, rom=C, tool=None, reply=None, think=1.0):
        s.e=e=mk(rom); s.t=0.; s.q=[]; s.out=[]; s.tool=tool or (lambda f,t:[]); s.reply=reply; s.think=think; s.ev=[]; s.got=[]
        e.mmio(FR,0); e.stub(0x5FD8,fn=s.tx); e.stub(0xDCE4,fn=s.event)
        s.run(0x9CDE0)
    def run(s,f,**r):
        s.e.mmio(FR,int(s.t*TPM)&0xFFFFFFFF); s.e.steps=0; s.e.call(f,regs={int(k[1:]):v for k,v in r.items()},max_steps=10**6)
    def tx(s,m):
        f=bytes(m.read(A(0xB6BC)+i,1) for i in range(8)); s.out.append((round(s.t,2),f.hex())); m.R[0]=0
        s.q.append((s.t+.25,'conf',None)); s.q+=[(s.t+.25+d,'rx',g) for d,g in s.tool(f,s.t)]
    def event(s,m):
        s.ev.append((round(s.t,2),m.R[4],m.R[5],m.read(m.R[6],4),m.read(m.R[6]+4,4)))
        if (m.R[4],m.R[5])==(2,0) and s.reply: s.q.append((s.t+s.think,'answer',m.read(m.R[6],4)))
    def rx(s,f):
        for i in range(8): s.e.write(A(0xB6B4+i),1,(f+b'\0'*8)[i])
        s.run(0x9CF72,r4=0x7E0)
    def go(s,frames,until):
        s.q+=[(d,'rx',f) for d,f in frames]; nxt=s.t
        while s.t<until:
            s.q.sort(key=lambda x:x[0])
            if s.q and s.q[0][0]<=nxt:
                s.t,k,d=s.q.pop(0)
                if k=='conf': s.run(0x9CFA8)
                elif k=='rx': s.rx(d)
                else: s.answer(d)
            else: s.t=nxt; nxt+=1.; s.run(0x9DD0C)
        return s
    def answer(s,sid):
        e=s.e; r=s.reply; b=0xFFFF6000
        for i,x in enumerate(r): e.write(A((b&0xFFFF)+i),1,x)
        s.run(0x9CFEE,r4=sid,r5=A(0x6000),r6=len(r)); p=A(0x6400)
        for i,v in enumerate((sid,len(r),8,0)): e.write(p+4*i,4,v)
        s.run(0x9CE7E,r4=p)
def split(b):
    if len(b)<8: return [bytes([len(b)])+b]
    f=[bytes([0x10|len(b)>>8,len(b)&255])+b[:6]]; b=b[6:]; n=1
    while b: f.append(bytes([0x20|n&15])+b[:7]); b=b[7:]; n+=1
    return f
def ask(n, size=1, gap=.25, fc=.25, stmin=0, bs=0, think=1., cut=None, until=300, again=None):
    """One log request for n one-byte items; gap = ms between the tool's frames; cut = stop after that many of them."""
    F = split(bytes([0xA8, 0]) + b''.join(bytes([0xFF, 0x60, i & 255]) for i in range(n))); st = {'c': 0}
    def tool(f, t):
        if f[0] >> 4 == 3 and not st['c']: st['c'] = 1; return [(gap * (i + 1), g) for i, g in enumerate(F[1:][:cut])]
        if f[0] >> 4 == 1 and fc is not None: return [(fc, bytes([0x30, bs, stmin]))]
        return []
    b = Bus(tool=tool, reply=bytes([0xE8]) + bytes(i & 255 for i in range(n)), think=think)
    b.go([(.3, F[0])] + ([(again, bytes([1, 0xA8]))] if again else []), until); return b
def summary(b):
    fr = [f for t, f in b.out]; r = [(t, f) for t, f in b.out if f[0] in '012' and f[2:4] != '7f']
    return {'first answer frame': r[0][0] if r else None, 'last': r[-1][0] if r else None, 'frames': len(r)}
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    a = ask(46); P('M1', a.out[0][1].startswith('300000') and 5 <= a.out[0][0] - .3 <= 6.5, f'the ECU lets the tool go on after {a.out[0][0] - .3:.1f} ms, with no wish for pauses: {a.out[0][1][:6]}')
    t = [x for x, f in a.out[1:]]; d = [round(q - p, 2) for p, q in zip(t, t[1:])]; P('M2', set(d[1:]) == {2.0}, f'46 bytes: gaps between the answer frames {d} ms although the tool allows 0')
    z = {n: summary(ask(n)) for n in (10, 28, 46, 60, 84)}; P('M3', z[84]['last'] > z[46]['last'], f'bytes asked -> ms from the first request frame to the last answer frame { {n: v["last"] - .3 for n, v in z.items()} }')
    y = {k: summary(ask(46, stmin=k))['last'] for k in (0, 1, 2, 5, 10)}; P('M4', y[0] == y[1] < y[5], f'46 bytes, pause asked by the tool (ms) -> last answer frame at {y}')
    c = ask(46, cut=10, until=400, again=350); P('M5', not [x for x in c.ev if x[0] < 340 and x[1:3] == (2, 0)] and any(x[0] > 345 for x in c.ev), f'tool stops in the middle of its request: events {c.ev}, code {c.e.read(A(0xB04E), 1)}')
    c = ask(46, fc=None, until=400, again=350); P('M6', len([1 for x, f in c.out if f[0] == '2']) == 0 and any(x[0] > 345 for x in c.ev), f'tool never lets the ECU go on: frames sent {len(c.out)}, events {c.ev}')
    c = ask(46, think=120.); P('M7', any(f.startswith('037fa878') for t, f in c.out), f'answer needs 120 ms: {[(t, f[:8]) for t, f in c.out[:4]]}')
    c = ask(46, gap=160., until=2000); P('M8', not any(f[0] == '1' for t, f in c.out), f'160 ms between the tool frames: {[(t, f[:8]) for t, f in c.out]}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
