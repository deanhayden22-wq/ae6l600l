#!/usr/bin/env python3
"""The open questions only a car log can settle, as data (item 443).  Running it writes docs/car-log-list.md and logs/logcfg_car_groups.txt.
Row: address, type (f4 / u2 / u1), channel name, question it decides, what each answer means, corrections item."""
import os
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
SIZE = {'f4': 4, 'u2': 2, 'u1': 1}
LIMIT, BASE, SWAP = 84, 57, 18                      # bytes one request may ask for (item 386); logcfg.txt without its SWAP block, and that block (items 608, 610)
G = [
 ('A', 'Full-throttle pull, 3rd and 4th gear', 'Two pulls to 6000 rpm. The most useful drive.', [
  (0x7E9C, 'f4', 'TimCyl4', 'How much more timing has cylinder 4?', 'expect up to 1.05 above logged timing', 441),
  (0x323C, 'f4', 'IamStep', 'Was the learned knock table wiped in the pull?', 'back to 0.25 = wiped; compare KnkMode', 243),
  (0x8354, 'f4', 'PumpDuty', 'Does the fuel pump run at 100 % under load?', 'under 100 above 8 psi would be new', 324),
  (0x8360, 'f4', 'PumpFlow', 'How far off is the ECU flow estimate?', 'compare with injector duty after a swap', 324)]),
 ('B1', 'Normal mixed drive with lifts and shifts', 'Twenty minutes, warm engine.', [
  (0x77C8, 'f4', 'CL_tgt', 'What does closed loop aim at?', 'about 1.0 warm', 408),
  (0x805C, 'f4', 'TipPull', 'Is the short timing drop after a pedal press the stock pull?', 'equals the drop: yes', 224),
  (0x7C3C, 'f4', 'TipAmt', 'How much fuel does a tip-in pulse add?', 'microseconds added per pulse; TipCount goes up with each and is 0 again 0.18 s after the last; expect about 5 on a stab', 495),
  (0xAD44, 'u1', 'CodeLamp', 'Is a trouble code stored?', '1 = yes, or it was and three good drives have not passed. 0 = no code is changing timing, boost or cams; the front sensor codes can show as 0', 1707)]),
 ('B2', 'Normal mixed drive: load, engine speed and torque the maps use', 'Same drive, other channels.', [
  (0x63F8, 'f4', 'ECU_load', 'Which load do the tables really use?', 'expect up to 7 % above logged load', 114),
  (0x6790, 'u1', 'RpmMode', 'Do the maps read a smoothed engine speed on roll-ons?', '1 at part load: yes, compare MapRPM', 133),
  (0x679C, 'f4', 'MapRPM', 'same', 'same', 133)]),
 ('C', 'Overrun: coast in gear from 4000 rpm to idle, five times', 'Warm engine.', [
  (0x5FB7, 'u1', 'CutEnd', 'Does a request from another unit end the cut?', '1 at the end of a cut: yes', 392),
  (0x7912, 'u1', 'RearTrim', 'Is the lean-step fuel correction ever armed?', '0 always: it never acts', 152),
  (0x77D8, 'f4', 'LeanStep', 'same', '-0.06 for up to 15 s after a fuel cut, 140 s after one of over 5 s (already seen in the mixture)', '152, 928, 932'),
  (0x89C8, 'f4', 'IdlePcor', 'Is the pressure correction behind a dip when coasting to a stop?', 'moves together with the dip: yes', 309),
  (0x89B8, 'f4', 'IdlePwant', 'same', 'wanted pressure, compare with MAP', 309)]),
 ('D1', 'Highway, 10 minutes', 'Steady 65 to 75 mph, once with cruise control.', [
  (0x90A8, 'f4', 'CruiseW', 'How often do the Cruise maps apply?', '0 = Cruise, 1 = Non-Cruise', 219),
  (0x90BE, 'u1', 'CruiseReq', 'same', '1 = cruise maps asked for', 219),
  (0x6155, 'u1', 'CCtorque', 'Does cruise control ask for full torque on hills? One old log shows up to 290 (item 911)', '1 = its torque request is active', 332),
  (0x60AC, 'f4', 'CCreq', 'same', 'size of the request', 332)]),
 ('D2', 'Highway: cams and misfires', 'Same drive, other channels.', [
  (0x9184, 'f4', 'CamErr', 'How well do the cams follow?', 'near 0 when steady: good. A lasting error late in the drive: that cam or valve is slow', 413),
  (0x9288, 'f4', 'CamHold', 'same', 'hold duty, compare early and late in the drive', 413),
  (0x9FC9, 'u1', 'Rough', 'Does the engine come near the misfire limit?', 'counts in 200 turns; 0 is good', 331),
  (0x9FD1, 'u1', 'Mis1', 'Misfires of cylinder 1', '0 is good', 322),
  (0x9FD2, 'u1', 'Mis2', 'cylinder 2', '0 is good', 322),
  (0x9FD3, 'u1', 'Mis3', 'cylinder 3', '0 is good', 322),
  (0x9FD4, 'u1', 'Mis4', 'cylinder 4', '0 is good', 322)]),
 ('E1', 'Warm idle, 3 minutes', 'After a drive, no A/C.', [
  (0x320C, 'f4', 'IdlT1', 'Is one cylinder weak? Timing trims of cylinder 1 to 4', 'one at its limit: look at that cylinder', 225),
  (0x3214, 'f4', 'IdlT2', 'same', 'same', 225), (0x321C, 'f4', 'IdlT3', 'same', 'same', 225), (0x3224, 'f4', 'IdlT4', 'same', 'same', 225)]),
 ('E2', 'Warm idle: fuel trims and limits', 'Same idle, other channels.', [
  (0x31BC, 'f4', 'IdlF1', 'Fuel trims of cylinder 1 to 4', 'one at its limit: that injector or cylinder', 225),
  (0x31C4, 'f4', 'IdlF2', 'same', 'same', 225), (0x31CC, 'f4', 'IdlF3', 'same', 'same', 225), (0x31D4, 'f4', 'IdlF4', 'same', 'same', 225),
  (0x89EB, 'u1', 'IdlLimA', 'Does idle control reach its limits?', 'only useful if idle misbehaves', 326),
  (0x89ED, 'u1', 'IdlLimB', 'same', 'same', 326)]),
 ('F', 'Cold start, first 60 seconds', 'Overnight cold engine; start the logger at key-on.', [
  (0x8E7E, 'u1', 'AirValve', 'When do the cold-start air valves close?', '0 = shut; expect 20 s after the start, or when the car moves', 415),
  (0x7FBC, 'f4', 'ColdTim', 'Direct proof of the cold-start retard (already seen in the timing)', 'expect about 20 within 12 s, then 0', 464),
  (0x6458, 'f4', 'Tumble1', 'Do both tumble valves move?', '0 shut, 100 open', 222),
  (0x645C, 'f4', 'Tumble2', 'same', 'one stuck: that valve', 222),
  (0x90BE, 'u1', 'CruiseReq2', 'same', '1 = asked to open or shut', 222)]),
 ('H', 'Boost and duty: full-throttle pulls in 20.19e', 'For the 80 against 90 % duty test, 6 or more pulls a side. Also a pull in air under 45 F (item 511).', [
  (0x620C, 'f4', 'MAPabs', 'Is there more boost at 90 % duty than at 80 %?', 'mmHg absolute; the standard channel stops at 18.4 psi', 516),
  (0x5C98, 'f4', 'DutyOut', 'same', 'final duty', 516),
  (0x5CC4, 'f4', 'DutyMax', 'same', 'limit in force; duty equal to it: the limit decides', 516),
  (0x9718, 'u1', 'FlapOff', 'Does a tumble valve read as shut switch the boost off?', '1 = boost off by this', 468),
  (0x647C, 'u1', 'FlapShut', 'same', '1 = read as shut', 468)]),
 ('I', 'First drives with the new injectors', 'Half an hour, warm, with idle and steady 30 to 60 mph. Then run `scripts/trace/injector_errors_from_logs.py` (item 529).', [
  (0x4130, 'f4', 'BattV', 'Is dead time right at other battery voltages?', 'trims that move with voltage: that dead time column is off', 529),
  (0x7D8C, 'f4', 'PulseC3', 'How much wider does cylinder 3 run than the logged cylinder 1?', 'microseconds with dead time; 3 to 4 % wider from 5600 rpm is normal', 514),
  (0x8360, 'f4', 'PumpFlow2', 'Is the fuel pump estimate right after the swap?', 'far from injector duty: 0x0C14D0 was not scaled (item 518)', 324)]),
 ('J', 'Defrost on and off on the highway', '5th gear, steady, load about 1.0: two minutes on, two minutes off, three times.', [
  (0x5BE2, 'u1', 'ACcomp', 'Does the mixture follow the air conditioning compressor?', '1 = compressor on; wideband over command moves with it: pump voltage or grounds, not the program', 595),
  (0x8354, 'f4', 'PumpDuty2', 'same', '100 the whole time at load 1.0; compare only rows with the same duty', 595),
  (0x4130, 'f4', 'BattV2', 'same', 'volts; a drop with the compressor on that goes with a leaner wideband: pump voltage', 595)]),
 ('K', 'One lift of more than 6 s in gear, then two minutes of steady driving', 'Warm engine, three times.', [
  (0x43FC, 'f4', 'RearO2', 'Why does the ECU hold the richer aim after a long lift?', 'rear sensor voltage: slow to rise after the lift = the sensor, see code P013F', 932),
  (0xA4DD, 'u1', 'RearTest', 'same', 'state of the rear sensor test', 932),
  (0x7824, 'u2', 'LeanCnt', 'same', 'counter of the richer aim', '928, 932'),
  (0x77D8, 'f4', 'LeanStep2', 'same', '-0.06 while the richer aim is on', '928, 932'),
  (0x40D0, 'f4', 'FrontV', 'Is the front oxygen sensor getting slow?', 'voltage before the ECU speed limit: it should jump within 0.1 s when fuel comes back', 954)]),
 ('L', 'Warm idle and a few stops, compressor on and off', 'Ten minutes, best on the first drives after a flash.', [
  (0x345C, 'f4', 'AirLearn', 'How much idle air has the ECU learned?', 'near 0 after a flash; engine speed dips on a clutch-in go with a low value', '910, 930, 933'),
  (0x346C, 'u2', 'AirLearnN', 'same', 'counts up while it learns', 933),
  (0x8A14, 'f4', 'AirLearnU', 'same', 'the part in use now', '910, 930'),
  (0x8A50, 'f4', 'AirAC', 'What does the compressor add?', 'steps up with the compressor', 910)]),
 ('M', 'Cold drive-away, first 3 minutes', 'Overnight cold engine; once with the compressor off, once with defrost on.', [
  (0x7FBC, 'f4', 'ColdTim2', 'When does the cold-start retard end?', 'half a second after the pedal is pressed', '920, 926'),
  (0x63D4, 'f4', 'AirSum', 'same', 'grams of air since the start, held during fuel cuts', 920),
  (0x8000, 'f4', 'ColdTim3', 'Is the second retard hidden by the compressor?', '4.92 with the compressor off, 0 with it on (ACon in logcfg.txt)', '926, 938')]),
 ('N', 'Town driving with shifts and lifts: sudden timing drops', 'Fifteen minutes, warm.', [
  (0x805C, 'f4', 'TipPull2', 'Which drops are the pull after a pedal press?', 'equals the drop: this one', 915),
  (0x8028, 'f4', 'LiftPull', 'Which are the clutch-lift pull?', 'equals the drop: this one', '462, 922'),
  (0x7EC8, 'f4', 'CoastTim', 'Which are the coasting timing?', 'equals logged timing: this one', '226, 922')]),
]
PLAIN = [
 ('Any drive, `logcfg.txt` as it is', 'Is `0xFFFF65C0` the neutral switch, and is the air conditioning rule right? `python3 scripts/after_a_drive.py "logs/<folder>"` says it', '901, 1258, 1277'),
 ('One full-pedal pull with both wastegate duty tables at 0', 'What pressure does the wastegate spring hold? No map goes below it', 530),
 ('A full pull in air under 45 F', 'Does the smaller duty limit cost spool?', 511),
 ('A normal summer drive with the car as it is', 'Is the light load tilt the season or a change to the car?', 528),
 ('An hour of mixed driving with lifts and presses, `logcfg.txt` as it is', 'Is the knock in the first second after a pedal press real? `python3 scripts/knock_or_noise.py "logs/<folder>"` says it', 1209),
 ('The same hour of driving', 'Is one cylinder loud all the time under load? `python3 scripts/loud_cylinder.py "logs/<folder>"` says it', 1790),
]
PARKED = [
 ('Engine off, key on', 0x2060, 'u1', 'Has the ECU ever had an internal fault?', '0 = none since the battery was connected; else read 12 bytes per entry from `0xFFFF2064`', 372),
 ('Engine off, key on', 0x6C4C, 'u1', 'Has a self-test ever failed?', '128 or more = a stored fault number; `0xFFFF6C4D` is the second', 321),
 ('Right after a hard drive, before key-off', 0x5BAE, 'u1', 'Did the ECU run out of time? 13 bytes', 'all 0 = never', 398),
 ('After any flash, before a drive', 0xA374, 'u1', 'Are all code tests finished?', '0 = yes', 344),
 ('With a misfire code, before clearing', 0x259C, 'f4', 'Where did it misfire?', 'rpm; load % at `0xFFFF25A4`, coolant at `0xFFFF25AC`', 342),
 ('When logged speed stands at 6.2 mph', 0x5E40, 'u1', 'Is it the network fault?', '1 = yes; needs a restart', 388),
 ('When the CRUISE lamp blinks', 0x20DA, 'u1', 'Why is cruise refused?', 'reason number, see item 287', 333),
 ('Once, before the first RAM patch: `scripts/liveview/ram_test.py` parked, then one normal drive, then `ram_test.py drive` before switching off', 0xB740, '1,984 bytes, and 736 from `0xFFFF3D20`', 'Is the free RAM really unused, and does writing it work?', 'every line PASS. It reads every byte, so it replaces `logs/logcfg_ram_check.txt`, which watches 9 spots. Key-off survival is `keep_test.py`', 472),
 ('Warm, engine off', 0x2150, 'f4', 'Does the throttle rest position move?', 'compare on two days with `0xFFFF2158`, `0xFFFF625C`', 338),
]


# text printed under a drive's table
AFTER = {'H': '''**First pull, to test the edits of 20.19e** (item 545): 3rd gear, full pedal from 2500 rpm, off the pedal at 5200. Beside the channels above log
FBKC, FLKC, wideband and injector time. In the program with a turbo model, 14.4 psi outside:

| rpm | Target psi | Boost psi | Duty % | Timing | Injectors open % |
|---|---|---|---|---|---|
| 3200 | 18.3 | 5 | 80 | 16.6 | 30 |
| 3600 | 18.3 | 11 | 75 | 14.7 | 42 |
| 4000 | 18.3 | 18 to 20 | 55 to 64 | 11.2 | 68 |
| 4400 | 18.3 | 18 to 19 | 56 to 65 | 11.4 | 73 |
| 4800 | 18.3 | 18 to 19 | 55 to 64 | 11.5 | 79 |
| 5200 | 18.3 | 18 to 19 | 54 to 64 | 12.6 | 85 |

Boost clearly under target with duty at 65: the max duty table holds it. Over 20 psi for longer than half a second: stop.

In 4th gear (item 553) the same numbers hold, except that boost is there from 3600 rpm, so timing is 14.2 at 3200 rpm and 10.7 at 3600. It tests other cells
(the 350 columns) and stays at full boost for 6 s instead of 2.5.'''}


def size(g):
    return sum(SIZE[r[1]] for r in g[3])


def doc():
    o = ['# What only the car can tell', '',
         'One list of every open question that needs a log or a parked read (items 106 to 954). Made by `scripts/trace/car_log_groups.py`; edit the list there.', '',
         f'**Normal drives need nothing from this page.** `logs/logcfg.txt` asks for {BASE + SWAP} of {LIMIT} bytes and covers a pull, the highway and knock at once (items 608, 610). '
         'The old group G (knock) is part of it now.', '',
         f'**For a special test:** take the SWAP block ({SWAP} bytes, marked) out of `logcfg.txt` and paste one group of `logs/logcfg_car_groups.txt` in its place. Every group is {SWAP} bytes or less, so the log stays as fast. '
         'Put the block back afterwards. None of these channels has been tried on the car.', '',
         '**Code P0108 in a pull** (items 358 and 418), the one finding that can cost power, shows in every log: wgdc at 0 while MAP stays high. It comes back as soon as pressure is under the limit (item 900), so look for short pieces.', '']
    for k, name, how, rows in G:
        o += [f'## {k}. {name}', '', f'{how} {size((k, name, how, rows))} bytes.', '', '| Address | Type | Channel | Question | What the answer means | Item |', '|---|---|---|---|---|---|']
        o += [f'| `0xFFFF{a:04X}` | {({"f4": "float", "u2": "16 bit", "u1": "byte"})[t]} | {c} | {q} | {m} | {i} |' for a, t, c, q, m, i in rows] + [''] + ([AFTER[k], ''] if k in AFTER else [])
    o += ['## Drives that need no extra channel', '', '| Drive | Question | Item |', '|---|---|---|'] + [f'| {a} | {q} | {i} |' for a, q, i in PLAIN] + ['']
    o += ['## Parked reads', '', '| When | Address | Type | Question | What the answer means | Item |', '|---|---|---|---|---|---|']
    o += [f'| {w} | `0xFFFF{a:04X}` | {({"f4": "float", "u1": "byte"}).get(t, t)} | {q} | {m} | {i} |' for w, a, t, q, m, i in PARKED]
    o += ['', '## Not on this list', '', 'How it feels, sensor and wiring faults, and anything a dyno or a wideband decides. Those are in `open-issues.md`.', '']
    return '\n'.join(o)


def cfg():
    o = ['; Channels for docs/car-log-list.md.  Paste ONE group into logcfg.txt IN PLACE OF its SWAP block.',
         '; Not yet tried on the car.  Made by scripts/trace/car_log_groups.py (items 443, 610).', '']
    for k, name, how, rows in G:
        o += [f';---------------- {k}. {name} ({size((k, name, how, rows))} bytes) ----------------']
        for a, t, c, *_ in rows:
            o += [f'paramname = {c}', f'paramid = 0xFF{a:04X}'] + {'f4': ['isfloat = 1'], 'u2': ['databits = 16'], 'u1': []}[t] + ['scalingrpn = x', '']
    return '\n'.join(o)


FILES = (('docs/car-log-list.md', doc), ('logs/logcfg_car_groups.txt', cfg))
if __name__ == '__main__':
    for p, f in FILES:
        open(os.path.join(ROOT, p), 'w', encoding='utf-8').write(f())
        print('wrote', p)
