"""Item 386: how much one log request may ask for in the patched read service.  Runs the real handler 0x09A3AC."""
import sys; sys.path[:0]=['scripts/trace','scripts']
from emu_torque_self_tests import A, BINS, C, mk
from emu_output_duty_drivers import ports
def req(rom,items,fill=None,vals=None):
    e=mk(rom); b=[0]+[x for t in items for x in t]; w=[]; e.log=w; q=[]
    e.write(A(0xB6DF),1,0xA8); base=A(0xB454); e.write(base,2,1)
    if fill: 
        for a in range(0x6000,0x6200): e.write(A(a),1,fill)
    for k,v in (vals or {}).items(): e.write(A(k),4,v)
    e.stub(0x9D052,fn=lambda m:[m.write(m.R[5]+i,1,b[i]) for i in range(m.R[6]&0xFFFF)])
    e.stub(0x9CABE,fn=lambda m:q.append('sent')); e.stub(0x98686,fn=lambda m:q.append(f'no {m.R[5]&0xFF:02X}'))
    o=e.write
    def wr(a,s,v): 
        if not (0xFFFF0000<=(a&0xFFFFFFFF)<0xFFFF0000+0x2000 and 0): e.log.append(((a&0xFFFFFFFF),s,v))
        return o(a,s,v)
    e.write=wr; e.steps=0
    e.call(0x9A3AC,regs={4:len(b)},max_steps=10**6); e.write=o
    return e,q,w

SIZE = {0xFF: 1, 0xF2: 2, 0xF4: 4}
def state(tag, n):
    try: e, q, w = req(C, [(tag, 0x60, (i * 4) & 0xFF) for i in range(n)], fill=0x33)
    except Exception as x: return 'stray write ' + str(x)[25:35]
    if q[0] != 'sent': return q[0]
    return ('ok' if not e.read(A(0xB44C), 2) else 'length cell' if not e.read(A(0xB450), 1) else 'mode byte' if e.read(A(0xB454), 2) != 13107 else 'buffer header')
def stray(v):
    """25 four-byte items; the 25th holds the float v.  Where does the byte after it go?"""
    try: e, q, w = req(C, [(0xF4, 0x60, i * 4) for i in range(25)], vals={0x6060: T.f2b(v)})
    except Exception as x: return str(x)[25:35]
    f = sorted({a for a, s, x in w if 0xFFFFB6E0 <= a < 0xFFFFBE00 or a >= 0xFFFFC000 or a < 0xFFFFB2F4}); return hex(f[0]) if f else 'none'
if __name__ == '__main__':
    import emu_requested_torque as T
    globals()['T'] = T; ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    r = {tag: [state(tag, n) for n in range(1, 86)] for tag in SIZE}
    first = {tag: {k: v.index(k) + 1 for k in dict.fromkeys(x for x in v if not x.startswith('stray'))} for tag, v in r.items()}
    P('L1', first[0xFF] == {'ok': 1, 'no 13': 85}, f'one-byte items: first count with each result {first[0xFF]}')
    P('L2', first[0xF2]['length cell'] == 45 and first[0xF2]['mode byte'] == 47, f'two-byte items {first[0xF2]}')
    P('L3', first[0xF4]['length cell'] == 23 and first[0xF4]['mode byte'] == 24, f'four-byte items {first[0xF4]}')
    z = {v: stray(v) for v in (1.0, 1.5, 14.7, 30.0, 100.0, 350.0, 3000.0)}
    P('L4', all(x.startswith('0xffff') and int(x, 16) >= 0xFFFFF000 for x in z.values()), f'25 four-byte items, value of the 25th -> address that gets one stray byte: {z}')
    import re; n = 0; tags = set(); ty = c = None; L = []
    for l in open('logs/logcfg.txt', errors='replace'):
        m = re.match(r'(\w+)\s*=\s*(.+)', l.split(';')[0].strip())
        if not m: continue
        k, v = m[1].lower(), m[2].strip()
        if k == 'type': ty = v
        if k == 'paramname': c = {'t': ty, 'n': 1}; L.append(c)
        if k == 'paramid': c['id'] = v
        if k == 'databits': c['n'] = int(v) // 8
        if k == 'isfloat' and v == '1': c['n'] = 4
    L = [x for x in L if x['t'] == 'ssmcan']; n = sum(x['n'] for x in L)
    P('L5', n <= 84 and {x['id'][:4] for x in L} <= {'0x00', '0xFF'}, f"logs/logcfg.txt: {len(L)} channels, {n} bytes, address tags {sorted({x['id'][:4] for x in L})}")
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
