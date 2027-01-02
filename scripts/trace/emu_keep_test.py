#!/usr/bin/env python3
"""Check scripts/liveview/keep_test.py against the ECU's own K-line code (20.19g), without a cable.

    python3 scripts/trace/emu_keep_test.py

  C1  the K-line code is the same in 20.19g as in the revision item 283 was traced on
  W1  the write frame changes exactly the four test bytes, and the reply is F0 + the same bytes
  W2  clear puts them back to 0
  R1  the read frame returns the right 26 bytes, and the program sorts kept / lost / wiped / changed
  P1  the whole program against a stand-in bridge that answers from the emulator, and it refuses with the engine running
  B1  the bridge's own list (needs mono and mcs): allows these frames and the three adjustments, refuses everything else
The frame header, length and checksum of the ECU's reply are built here, not by the ROM's serial driver.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), os.path.join(REPO, 'scripts', 'liveview'), HERE]
import emu_kline_frames as K              # noqa: E402
import keep_test as KT                    # noqa: E402
import kline                              # noqa: E402

A, report = K.A, K.report
MEM = range(0x2000, 0x8F00)               # everything below the serial line's own buffers


class Ecu:
    """RAM that lasts between frames; every frame runs through 0x05F08C / 0x05F316."""
    def __init__(self, rpm=0.0, trims=(0.02, -0.01, 0.03, 0.0)):
        self.ram = bytearray(0xC000)
        self.ram[0x2000:0x2002] = b'\xAA\x55'; self.ram[0x6624:0x6628] = struct.pack('>f', rpm)
        for t, v in zip(KT.TRIMS, trims): self.ram[t & 0xFFFF:(t & 0xFFFF) + 4] = struct.pack('>f', v)
        self.changed = set()

    def ask(self, frame):
        e = K.mk(G)
        for a in MEM: e.write(A(a), 1, self.ram[a])
        for i, b in enumerate(frame[:-1]): e.write(A(0x8F3D + i), 1, b)
        e.steps = 0; e.call(0x5F08C)
        body = frame[4:4 + frame[3]]; n = (len(body) - 2) // 3 if body[0] == 0xA8 else len(body) - 4
        out = [e.read(A(0x8F36), 1)]
        while len(out) < 1 + n:
            e.steps = 0; e.call(0x5F316); out += [e.read(A(0x903C + i), 1) for i in range(4)]
        for a in MEM:
            v = e.read(A(a), 1)
            if v != self.ram[a]: self.changed.add(a); self.ram[a] = v
        f = bytes([0x80, 0xF0, 0x10, 1 + n]) + bytes(out[:1 + n])
        return f + bytes([sum(f) & 0xFF])


class FakeBridge:
    def __init__(self, ecu): self.ecu = ecu
    def cmd(self, line): return 'OK'
    def ask(self, frame): return kline.reply_payload(self.ecu.ask(frame))


if __name__ == '__main__':
    G = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19g.bin'), 'rb').read()
    report('C1', G[0x5EC76:0x5F7BE] == K.C[0x5EC76:0x5F7BE], 'code 0x05EC76..0x05F7BD identical in 20.19g and 20.19c')
    cell = set(range(0x3FE4, 0x3FE8))
    u = Ecu(); p = kline.reply_payload(u.ask(KT.write_frame(KT.PATTERN)))
    report('W1', u.changed == cell and p == b'\xF0' + KT.PATTERN, f'changed {[hex(0xFFFF0000 + a) for a in sorted(u.changed)]}, reply {p.hex(" ")}')
    u.changed.clear(); p = kline.reply_payload(u.ask(KT.write_frame(KT.ZERO)))
    report('W2', u.changed == cell and u.ram[0x3FE4:0x3FE8] == KT.ZERO and p == b'\xF0' + KT.ZERO, f'after clear {u.ram[0x3FE4:0x3FE8].hex(" ")}')
    got = []
    for cellv, trims in ((KT.PATTERN, (0.02, 0, 0, 0)), (KT.ZERO, (0.02, 0, 0, 0)), (KT.ZERO, (0, 0, 0, 0)), (b'\x12\x34\x56\x78', (0.02, 0, 0, 0))):
        u = Ecu(trims=trims); u.ram[0x3FE4:0x3FE8] = cellv; r = KT.parse_read(kline.reply_payload(u.ask(KT.read_frame())))
        got.append((KT.verdict(r).split(':')[0], r['cell'] == cellv, r['marker'] == b'\xAA\x55', r['rpm'] == 0.0, all(abs(a - b) < 1e-6 for a, b in zip(r['trims'], trims)), not u.changed))
    report('R1', [g[0] for g in got] == ['KEPT', 'NOT KEPT', 'WIPED', 'CHANGED'] and all(all(g[1:]) for g in got), f'{[g[0] for g in got]}; a read changes nothing')
    u = Ecu(); a = KT.run('write', FakeBridge(u)); b = KT.run('read', FakeBridge(u)); c = KT.run('clear', FakeBridge(u))
    v = Ecu(rpm=800.0)
    try: KT.run('write', FakeBridge(v)); d = 'not refused'
    except RuntimeError as x: d = str(x)
    report('P1', a.startswith('WRITTEN') and b.startswith('KEPT') and c.startswith('CLEARED') and 'nothing was written' in d and not v.changed, f'write, read, clear in turn; running engine: "{d}"')
    if shutil.which('mcs') and shutil.which('mono'):
        with tempfile.TemporaryDirectory() as t:
            exe = os.path.join(t, 'b.exe')
            subprocess.run(['mcs', '-out:' + exe, os.path.join(REPO, 'scripts', 'liveview', 'j2534_bridge.cs')], check=True, capture_output=True)
            F = kline.frame; B0 = lambda a, d: F(b'\xB0' + a.to_bytes(3, 'big') + d); RD = lambda a: F(b'\xA8\x00' + a.to_bytes(3, 'big'))
            bad = bytearray(KT.write_frame(KT.PATTERN)); bad[-1] ^= 1
            yes = [KT.write_frame(KT.PATTERN), KT.write_frame(KT.ZERO), KT.read_frame(), kline.read_frame(list(kline.SETTINGS.values()))] + [kline.write_frame(s, s.neutral) for s in kline.SETTINGS.values()]
            no = [B0(0xFF3FE4, b'\xA5\x5A\xC3\x3D'), B0(0xFF3FE4, KT.PATTERN[:2]), B0(0xFF3FE4, KT.PATTERN * 2), B0(0xFF3FE0, KT.PATTERN), B0(0xFF6624, KT.ZERO), B0(0xFF2000, KT.ZERO), bytes(bad),
                  F(bytes.fromhex('B800006040')), F(bytes.fromhex('B8FF3FE4A5')), RD(0xFF3FE8), RD(0xFF3170), RD(0xFF2002), F(b'\xBF'), F(bytes.fromhex('A000FF200008'))]
            o = subprocess.run(['mono', exe], input=''.join('KCHECK ' + f.hex() + '\n' for f in yes + no) + 'QUIT\n', capture_output=True, text=True).stdout.split('\n')
            report('B1', all(x == 'OK' for x in o[:len(yes)]) and all(x.startswith('ERR') for x in o[len(yes):len(yes) + len(no)]) and len(o) >= len(yes) + len(no), f'{len(yes)} frames allowed, {len(no)} refused')
    else: print('SKIP  B1  mono is not installed')
    print('ALL PASS' if not K.FAILS else f'FAILED: {K.FAILS}'); sys.exit(1 if K.FAILS else 0)
