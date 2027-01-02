#!/usr/bin/env python3
"""Item 885 (plan row 685): one page that lists, by symptom, the address that says why.  Running it checks the rows and writes docs/which-byte-says-why.md.
   W1 every address has a label; W2 the type is the width of a real store to it; W3 the item named with it speaks of that address; W4 kept values hold the value first"""
import json, os, re, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import ram_writers as RW, table_probe as TP
import sh2e_emu as EM
TY = {'byte': 1, 'u16': 2, 'float': 4, 'u32': 4}
D, P = 'in a log', 'parked'
ROWS = [
 ('Less torque than the pedal asks for', [
  ('5FB5', 'byte', D, 'not 0 = another control unit caps the torque request', 221), ('5FB9', 'byte', D, 'the same question, second flag; log it beside the one above', 821),
  ('2438', 'u16', P, 'delay of the front lambda sensor, ms; 424 is the limit. Valid when byte `0xFFFF2470` is 0', 810),
  ('250E', 'byte', P, 'which throttle or pedal sensor failed, kept even when no code is left', 809), ('2510', 'byte', P, 'the same', 809)]),
 ('Boost under target at full pedal', [
  ('5C98', 'float', D, 'wastegate duty sent', 835), ('5CC4', 'float', D, 'duty limit in force. Equal to the duty: the limit decides', 835)]),
 ('Throttle does not follow', [
  ('9760', 'u16', D, 'counts while the plate stands too far open; P2119 at the limit in u16 `0xFFFF9770`', 832), ('A378', 'u16', D, 'counts while the plate does not follow; 125 = P2119', 825),
  ('6300', 'float', D, 'throttle sensor 1; compare with the next at steady throttle', 836), ('6304', 'float', D, 'throttle sensor 2; a growing gap is the early sign of a failing sensor', 836),
  ('3204', 'float', P, 'must be 0; anything else takes that many degrees off the timing', 842)]),
 ('One cylinder drops out or runs rough', [
  ('9FBE', 'u16', D, 'rough firings, one counter per cylinder; the next three are `9FC0`, `9FC2`, `9FC4`. Even and near 0 is good', 813), ('9FAA', 'u16', D, 'misfires in 1000 turns; the code comes at 17', 840),
  ('A22D', 'byte', D, 'injector 1 line; the next three bytes are 2 to 4. 1, 2 or 3 = wiring or driver', 812), ('A239', 'byte', D, 'coil 1 line; the next three bytes are 2 to 4. The same', 812),
  ('25B4', 'float', P, 'engine speed at the last stored misfire', 841), ('25BC', 'float', P, 'load at the last stored misfire', 841), ('25C4', 'float', P, 'coolant at the last stored misfire', 841)]),
 ('Mixture code or odd fuel', [
  ('97DC', 'byte', D, 'passes toward P0171 (lean); 39 make one count, 5 counts set the code', 824), ('97DD', 'byte', D, 'the same for P0172 (rich)', 824),
  ('AF2F', 'byte', P, '1 = first lean failure noted in this drive', 832), ('AF30', 'byte', P, '1 = first rich failure noted in this drive', 832), ('78A3', 'byte', D, 'log it if learned fuel does not move on a hot day', 817)]),
 ('Cams', [
  ('91D7', 'byte', D, 'why a cam moves or does not', 805), ('9184', 'float', D, 'error of cam 1, degrees; positive = behind', 846), ('9188', 'float', D, 'error of cam 2', 846), ('9244', 'float', D, 'the target', 846)]),
 ('Lost crank or cam signal', [
  ('4192', 'byte', D, '255 in a healthy drive; less = the crank signal was lost for a moment', 830), ('4193', 'byte', D, '1 = crank position lost now', 830),
  ('44E8', 'byte', D, 'pulses of cam signal 1; the next three bytes are the others. One that stands still is lost', 831), ('44E4', 'byte', D, 'verdict for cam signal 1; the next three are the others. 0 right, 1 too few, 2 too many, 3 not known yet', 831)]),
 ('Cruise control will not switch on', [
  ('24A4', 'byte', P, 'kept fault: the two brake contacts disagree', 811), ('24E4', 'byte', P, 'kept fault: a stuck button', 811), ('95C0', 'byte', D, 'times one brake contact came late; the next three bytes are the other cases. 8 sets the kept fault', 824)]),
 ('Cooling and idle', [
  ('8E0F', 'byte', D, 'which rule drives the fans: 4 normal, 3 a sensor fault (both full), 1 or 2 a scan-tool test, 0 shutting down', 820), ('A8B4', 'float', D, 'on a cold drive, beside float `0xFFFFA8AC`: health of the thermostat', 828),
  ('87EC', 'float', D, 'base idle air in use on a cold idle; beside coolant', 845), ('87A0', 'float', D, 'idle air asked for; beside float `0xFFFF88FC`, the floor in gear', 834)]),
 ('After a flash', [
  ('A5D6', 'u16', P, 'must stay 0; 32 = P0605, a ROM region checks wrong', 827), ('A5D2', 'u16', P, 'which region', 827), ('A5D4', 'u16', P, 'climbs to 125 when all is good', 827)]),
]
ALL = [(int(a, 16), t, i) for _, q in ROWS for a, t, w, m, i in q]


def widths(e):
    return [(a, z) for a, z, k, pc in RW.static(e)[1] if k == 'W']


if __name__ == '__main__':
    L = {int(r['address'], 16): r for r in json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']}
    got = {}
    with Pool(5) as p:
        for l in p.imap_unordered(widths, RW.ENTRY, chunksize=40):
            for a, z in l: got.setdefault(a, set()).add(z)
    bad = [f'{a:04X}' for a, t, i in ALL if 0xFFFF0000 | a not in L]
    print('FAIL ' if bad else 'PASS ', f'W1  {len(ALL)} addresses, {len(bad)} without a label', bad)
    kind = lambda a: {'u8': 1, 'u16': 2, 'f32': 4, 'u32': 4}.get((re.match(r'(u8|u16|f32|u32)', L[0xFFFF0000 | a]['comment']) or ['?'])[0])
    pair = lambda a, n: 2 * n in got.get(a, ())                                                   # kept value: value first, then its inverse
    near = lambda a, n: not got.get(a) and 0xFFFF0000 | a + n in L                               # written through a pointer: the next label sits one value further
    how = {a: 'width' if TY[t] in got.get(a, ()) else 'label' if TY[t] == kind(a) else 'pair' if pair(a, TY[t]) else 'spacing' if near(a, TY[t]) else None for a, t, i in ALL}
    b2 = [(f'{a:04X}', t, sorted(got.get(a, ())), kind(a)) for a, t, i in ALL if not how[a]]
    print('FAIL ' if b2 else 'PASS ', f'W2  {len(b2)} with another width than the page says', b2[:6], {k: list(how.values()).count(k) for k in sorted(set(map(str, how.values())))})
    m = EM.Emu(TP.C); m.call(0x0BE9B0, regs={4: 424}); v = m.R[0] & 0xFFFFFFFF
    b4 = v >> 16 != 424 or v & 0xFFFF != 424 ^ 0xFFFF
    print('FAIL ' if b4 else 'PASS ', f'W4  the packing routine 0x0BE9B0 puts the value first: 424 -> {v:08X}')
    it = {int(x.split('.')[0]): x for x in re.split(r'\n## (?=\d+\. )', open(os.path.join(R, 'docs/corrections.md')).read())[1:]}
    say = lambda a, i: f'{a:04X}' in it.get(i, '') or any(f'{a:04X}' in open(os.path.join(R, t), errors='replace').read() for t in re.findall(r'disassembly/analysis/\w+\.txt', it.get(i, '')))
    b3 = [(f'{a:04X}', i) for a, t, i in ALL if not say(a, i)]
    print('FAIL ' if b3 else 'PASS ', f'W3  {len(b3)} not named in their item', b3[:6])
    o = ['# Which byte says why', '', 'One page by symptom (corrections item 885). Made by `scripts/trace/emu_which_byte_says_why.py`; edit the list there.', '',
         'The ECU keeps a reason for most of what it does. Find the symptom, then log or read that address. "Parked" values are kept and need one read with the key on. Nothing here needs a log today.', '',
         'The meaning comes from the code and the emulator. Few of these have been watched on the car.', '']
    for h, q in ROWS:
        o += [f'## {h}', '', '| Address | Type | When | What it says | Item |', '|---|---|---|---|---|'] + [f'| `0xFFFF{a}` | {t} | {w} | {m} | {i} |' for a, t, w, m, i in q] + ['']
    ok = not (bad or b2 or b3 or b4)
    if ok: open(os.path.join(R, 'docs/which-byte-says-why.md'), 'w').write('\n'.join(o))
    print(f'\n{len(ALL)} rows.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
