#!/usr/bin/env python3
"""Check scripts/liveview/ram_test.py and its bridge against the ECU's own K-line code (20.19g), without a cable.  About 40 seconds.

    python3 scripts/trace/emu_ram_test.py

  C1  the K-line code is the same in 20.19g as in the revisions items 283 and 311 were traced on
  F1  byte by byte through the receive interrupt: block writes and reads of 1, 50 and 128 bytes do what the program expects
  F2  a write cut off while it is sent, or with a wrong checksum, changes nothing; the next good one works after 12 ms of silence
  F3  a write is stored 4 bytes at a time WHILE THE REPLY GOES OUT: when the reply stops halfway, so does the write
  A1  the lowest address the write command accepts is 0xFFFF3FE4; the valet setting at 0xFFFF3FD0 is refused
  P1  the whole program on a healthy ECU: all PASS, and the only RAM it changed is the spare block, which ends at 0
  P2  each fault is reported: a byte changed while idling, in the kept block, on the drive, a lost write, a damaged message that is acted on
  P3  it refuses to write with the engine running at the start, and survives a restart while cranking and a cable that opens one line at a time
  B1  the bridge's own list (needs mono and mcs)
The command-level runs (P) build the reply's header and checksum here; F uses the ROM's serial driver with a small model of the port.
"""
import contextlib, io, os, shutil, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), os.path.join(REPO, 'scripts', 'liveview'), HERE]
import emu_kline_frames as K              # noqa: E402
import emu_serial_line_framing as L       # noqa: E402
import kline, ram_test as RT              # noqa: E402,E401
import sh2e_emu; sh2e_emu.STACK_TOP = 0xFFFF12DC   # noqa: E402,E702  (the chip's own stack; the usual one of this emulator lies inside the spare block)

A, report, F = K.A, K.report, kline.frame
G = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19g.bin'), 'rb').read()
B0 = lambda a, d: F(b'\xB0' + a.to_bytes(3, 'big') + d)
A0 = lambda a, n: F(b'\xA0\x00' + a.to_bytes(3, 'big') + bytes([n - 1]))


class Line(L.Line):
    """The ROM's receive interrupt, command reader and reply sender; every byte the ECU sends is echoed back to it, as on the wire."""
    def __init__(s):
        L.C, keep = G, L.C; super().__init__(); L.C = keep
        s.sent = []; s.reg[0xFFFFEC0A] = 0
        for f in (0x5F08C, 0x5F022): s.e.stubs.pop(f)
        w = s.e.write

        def wr(a, n, v):
            if a & 0xFFFFFFFF == 0xFFFFF003: s.sent.append(v & 255)
            w(a, n, v)
        s.e.write = wr

    def ask(s, frame, stop=None):
        s.sent.clear(); done = quiet = 0
        for b in frame: s.rx(b)
        while quiet < 30:
            s.tick(1); quiet += 1
            while done < len(s.sent):
                done += 1; quiet = 0
                if stop and done >= stop: return bytes(s.sent)
                s.rx(s.sent[done - 1])
        return bytes(s.sent)

    def mem(s, a, n): return bytes(s.e.read(0xFF000000 | a + i, 1) for i in range(n))


class Ecu:
    """Command level: RAM that lasts between frames.  rom=True: every frame through 0x05F08C / 0x05F316.  Else a copy of what F1 and P1 show they do."""
    def __init__(s, rpm=0.0, rom=False):
        s.rom = rom
        s.e = K.mk(G); s.ram = lambda a, n: bytes(s.e.read(0xFF000000 | a + i, 1) for i in range(n)); s.stored = set(); s.log = []; s.both = True; s.fault = None
        w = s.e.write
        def wr(a, n, v):
            if s.e.pc in range(0x5F718, 0x5F7C0) and a & 0xFFFFFF not in range(0xFF8F28, 0xFF9054) and 0xFF2000 < a & 0xFFFFFF < 0xFFC000: s.stored |= {a & 0xFFFFFF}       # not the serial line's own cells, the stack or a chip register
            w(a, n, v)
        for a in (*range(0xFF2000, 0xFF4000, 4), *range(0xFFB700, 0xFFBF00, 4)): w(0xFF000000 | a, 4, 0)
        s.put(0xFF3D40, b'\x12\x34'); s.put(0xFF3FE4, b'\xA5\x5A\xC3\x3C'); s.set_rpm(rpm); s.e.write = wr

    def put(s, a, d): [s.e.write(0xFF000000 | a + i, 1, x) for i, x in enumerate(d)]
    def set_rpm(s, r): s.put(0xFF6624, struct.pack('>f', r))

    def cmd(s, line):
        s.log.append(line.split()[0]); c = s.log[-1]
        if c == 'KOPEN' and not s.both and 'CANCLOSE' not in s.log: raise RuntimeError('busy')
        if c == 'REQ': return 'RSP E8' + s.ram(0xFF6624, 4).hex()
        if c in ('KCUT', 'KBAD') and s.fault == 'acts on damage': s.ask(bytes.fromhex(line.split()[-1]))
        return 'OK'

    def ask(s, f):
        e, body = s.e, f[4:4 + f[3]]
        n = {0xA8: (len(body) - 2) // 3, 0xB0: len(body) - 4, 0xA0: body[-1] + 1}[body[0]]
        if not s.rom:
            if body[0] == 0xB0: s.stored |= {int.from_bytes(body[1:4], 'big') + i for i in range(n)}; s.put(int.from_bytes(body[1:4], 'big'), b'\0' if s.fault == 'lost write' and n == 1 else body[4:]); return b'\xF0' + body[4:]
            if body[0] == 0xA0: return b'\xE0' + s.ram(int.from_bytes(body[2:5], 'big'), n)
            return b'\xE8' + b''.join(s.ram(int.from_bytes(body[i:i + 3], 'big'), 1) for i in range(2, len(body), 3))
        for i, b in enumerate(f[:-1]): e.write(A(0x8F3D + i), 1, b)
        e.write(A(0x9048), 2, 0); e.write(A(0x8F34), 4, 0); e.steps = 0; e.call(0x5F08C); out = [e.read(A(0x8F36), 1)]
        while len(out) < 1 + n: e.steps = 0; e.call(0x5F316); out += [e.read(A(0x903C + i), 1) for i in range(4)]
        r = bytes([0x80, 0xF0, 0x10, 1 + n]) + bytes(out[:1 + n])
        return kline.reply_payload(r + bytes([sum(r) & 255]))


def go(u, what='parked', start=None, tick=None):
    """Run the program against ECU u.  start() is the person starting the engine; tick() happens in each 15 s wait."""
    asked = []
    def ask(_):
        asked.append(1)
        if len(asked) == 1: u.set_rpm(780.0); start and start()
    t = RT.Test(u, ask, lambda _: tick and tick())
    with contextlib.redirect_stdout(io.StringIO()):
        try: t.parked() if what == 'parked' else t.later(what == 'drive')
        except RuntimeError as x: t.say(False, f'STOPPED: {x}')
    return t


def framing():
    report('C1', G[0x5EBE4:0x5F7BE] == K.C[0x5EBE4:0x5F7BE], 'code 0x05EBE4..0x05F7BD identical in 20.19g and 20.19c')
    ok = []
    for n in (1, 50, 128):
        s = Line(); d = RT.pattern(0xFFB800, n, 1); w = s.ask(B0(0xFFB800, d)); m = s.mem(0xFFB7FC, n + 8); r = s.ask(A0(0xFFB800, n))
        ok.append(w[3:-1] == bytes([n + 1, 0xF0]) + d and m == bytes(4) + d + bytes(4) and r[3:-1] == bytes([n + 1, 0xE0]) + d)
    report('F1', all(ok), f'write, neighbours, reply and block read right for 1, 50 and 128 bytes: {ok}')
    d = RT.pattern(0xFFB800, 20, 1); f = B0(0xFFB800, d); res = []
    for part in (f[:10], f[:-1], f[:-1] + bytes([f[-1] ^ 255])):
        s = Line(); [s.rx(b) for b in part]; s.tick(12); res.append((not any(s.mem(0xFFB800, 20)) and not s.sent, s.ask(f)[4:-1] == b'\xF0' + d and s.mem(0xFFB800, 20) == d))
    report('F2', all(all(r) for r in res), f'cut after 10 bytes, without the last byte, wrong checksum: (nothing stored, next one works) {res}')
    got = []
    for k in (1, 5, 9, 13):
        s = Line(); s.ask(f, stop=k); m = s.mem(0xFFB800, 20); got.append((k, sum(x > 0 for x in m), m[:sum(x > 0 for x in m)] == d[:sum(x > 0 for x in m)]))
    report('F3', [g[1] for g in got] == [0, 4, 8, 12] and all(g[2] for g in got), 'reply stopped after byte ' + ', '.join(f'{k}: {n} of 20 stored' for k, n, _ in got))
    fl = {a: K.flags(0xFF000000 | a) for a in (0xFF3FD0, 0xFF3FE3, 0xFF3FE4, 0xFFB740, 0xFFBEFF)}
    report('A1', fl == {0xFF3FD0: 'r-', 0xFF3FE3: 'r-', 0xFF3FE4: 'rw', 0xFFB740: 'rw', 0xFFBEFF: 'rw'}, str({hex(a): v for a, v in fl.items()}))


def program():
    free = set(range(0xFFB740, 0xFFBF00)); fails = lambda t: [x for x in t.lines if x.startswith('FAIL')]
    u = Ecu(rom=True); t = go(u); d = go(u, 'drive'); k = go(u, 'kept')
    report('P1', not (t.bad or d.bad or k.bad) and u.stored == free and not any(u.ram(0xFFB740, 1984)) and len(t.lines) > 18, f'{len(t.lines)} + {len(d.lines)} + {len(k.lines)} result lines, no FAIL; wrote {len(u.stored)} addresses, all in the spare block: {u.stored <= free}')
    out = {}
    u = Ecu(); out['idle'] = fails(go(u, tick=lambda: u.put(0xFFB803, b'\0')))
    u = Ecu(); out['kept'] = fails(go(u, tick=lambda: u.put(0xFF3FD2, b'\x77')))
    u = Ecu(); go(u); u.put(0xFFB741, b'\x01'); out['drive'] = fails(go(u, 'drive'))
    u = Ecu(); go(u); u.put(0xFF3FE4, bytes(4)); out['key-off'] = fails(go(u, 'kept'))
    u = Ecu(); u.fault = 'lost write'; out['lost write'] = fails(go(u))
    u = Ecu(); u.fault = 'acts on damage'; out['damaged'] = fails(go(u))
    want = {'idle': 'live tuning timing table', 'kept': 'valet setting', 'drive': 'valet working bytes', 'key-off': 'keep_test bytes', 'lost write': 'wrong', 'damaged': 'cut off'}
    report('P2', all(any(want[n] in x for x in out[n]) for n in want), '; '.join(f'{n}: {len(v)} FAIL' for n, v in out.items()))
    u = Ecu(780.0); a = go(u); v = Ecu(); b = go(v, start=lambda: v.put(0xFFB740, bytes(1984))); w = Ecu(); w.both = False; c = go(w)
    report('P3', 'nothing was written' in fails(a)[0] and not u.stored and not b.bad and any('restarted while cranking' in x for x in b.lines) and not c.bad and 'REQ' not in w.log, 'refused with the engine running; restart and one-line cable handled')


def bridge():
    if not (shutil.which('mcs') and shutil.which('mono')): print('SKIP  B1  mono is not installed'); return
    with tempfile.TemporaryDirectory() as t:
        exe = os.path.join(t, 'b.exe'); subprocess.run(['mcs', '-out:' + exe, os.path.join(REPO, 'scripts', 'liveview', 'j2534_bridge.cs')], check=True, capture_output=True)
        yes = [B0(0xFFB740, b'\1' * 128), B0(0xFFBEFF, b'\1'), B0(0xFFB800, b'\1' * 50), A0(0xFFB740, 128), A0(0xFFBE80, 128), A0(0xFF3D20, 128), A0(0xFF3FFF, 1), F(b'\xA8\x00' + bytes.fromhex('FF6624FF6625FF6626FF6627'))]
        no = [B0(0xFFB73F, b'\1'), B0(0xFFBEFF, b'\1\1'), B0(0xFFBF00, b'\1'), B0(0xFFB740, b'\1' * 129), B0(0xFFB740, b''), B0(0xFF3FD0, b'\1'), B0(0xFF3FE4, b'\1' * 4), B0(0xFF6624, b'\1'), B0(0x00B800, b'\1'), A0(0xFF3D1F, 1),
              A0(0xFF3FFF, 2), A0(0xFFB73F, 1), A0(0xFFB740, 129), A0(0xFF2000, 4), F(bytes.fromhex('A001FFB74000')), F(bytes.fromhex('B8FFB74001'))]
        o = subprocess.run(['mono', exe], input=''.join('KCHECK ' + f.hex() + '\n' for f in yes + no) + 'KCUT 5 ' + no[0].hex() + '\nKBAD ' + no[0].hex() + '\nKBAD ' + yes[0].hex() + '\nQUIT\n', capture_output=True, text=True).stdout.split('\n')
        n = len(yes) + len(no)
        report('B1', all(x == 'OK' for x in o[:len(yes)]) and all(x.startswith('ERR') for x in o[len(yes):n]) and 'refused' in o[n] and 'refused' in o[n + 1] and 'not open' in o[n + 2], f'{len(yes)} frames allowed, {len(no)} refused; damaged copies only of allowed frames')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as t:
        RT.SNAP = os.path.join(t, 's.json'); framing(); program(); bridge()
    print('ALL PASS' if not K.FAILS else f'FAILED: {K.FAILS}'); sys.exit(1 if K.FAILS else 0)
