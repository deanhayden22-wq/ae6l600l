#!/usr/bin/env python3
"""The open questions only a car log can settle, as data (item 443).  Running it writes docs/car-log-list.md and logs/logcfg_car_groups.txt.
Row: address, type (f4 / u2 / u1), channel name, question it decides, what each answer means, corrections item."""
import os
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
SIZE = {'f4': 4, 'u2': 2, 'u1': 1}
LIMIT, BASE, KNOCK = 84, 46, 18                     # bytes one request may ask for (item 386); logcfg.txt without, and only, its Knock block (item 608)
BUDGET, ROOM = LIMIT - BASE, LIMIT - BASE - KNOCK   # left with the Knock block taken out, and with it in
G = [
 ('A', 'Full-throttle pull, 3rd and 4th gear', 'Two pulls to 6000 rpm. The most useful drive.', [
  (0x9707, 'u1', 'MapCode', 'Does P0108 set in boost and switch the wastegate off?', '1 with wgdc 0 above 22 psi: yes. 0 in every pull: the 0.58 s at 22.1 psi was not reached', 138),
  (0x7CB8, 'u1', 'RevCut', 'Is a fuel loss near redline the rev cut?', '1 = rev cut active; it ends only under 9.67 psi of boost', 435),
  (0x5D07, 'u1', 'BoostOff', 'Did low IAM and learned knock switch the boost off?', '1 = yes', 126),
  (0x8138, 'f4', 'KnkSigA', 'How close does the knock signal run to its threshold?', 'gap to KnkThrA large: real quiet; near 0 all the time: noise can trigger it', 411),
  (0x8154, 'f4', 'KnkThrA', 'same', 'same', 411),
  (0x81AD, 'u1', 'KnkA1', 'Which cylinder knocks, also above 6100 rpm where FBKC stays 0?', 'knocks of cylinder 1 since the ECU started', 532),
  (0x81AE, 'u1', 'KnkA2', 'same', 'cylinder 2', 532),
  (0x81AF, 'u1', 'KnkA3', 'same', 'cylinder 3', 532),
  (0x81B0, 'u1', 'KnkA4', 'same', 'cylinder 4', 532),
  (0x7E9C, 'f4', 'TimCyl4', 'How much more timing has cylinder 4?', 'expect up to 1.05 above logged timing', 441),
  (0x3244, 'u1', 'KnkMode', 'Was the learned knock table wiped in the pull?', 'low four bits go to 10 (0x0A) and FLKC to 0: wiped, knock was real', 243),
  (0x323C, 'f4', 'IamStep', 'same', 'back to 0.25 = wiped', 243),
  (0x8354, 'f4', 'PumpDuty', 'Does the fuel pump run at 100 % under load?', 'under 100 above 8 psi would be new', 324),
  (0x8360, 'f4', 'PumpFlow', 'How far off is the ECU flow estimate?', 'compare with injector duty after a swap', 324)]),
 ('B', 'Normal mixed drive with lifts and shifts', 'Twenty minutes, warm engine.', [
  (0x63F8, 'f4', 'ECU_load', 'Which load do the tables really use?', 'expect up to 7 % above logged load', 114),
  (0x77C8, 'f4', 'CL_tgt', 'What does closed loop aim at?', 'about 1.0 warm', 408),
  (0x805C, 'f4', 'TipPull', 'Is the short timing drop after a pedal press the stock pull?', 'equals the drop: yes', 224),
  (0x6254, 'u1', 'TipGate', 'Is tip-in fuel free to act?', '0 with the throttle open: yes', 226),
  (0x7C5C, 'u1', 'TipCount', 'How many tip-in pulses come on a stab, and while the car rocks in 2nd gear?', 'goes up by one per pulse; expect about 5 on a stab', 495),
  (0x7C3C, 'f4', 'TipAmt', 'same', 'microseconds added per pulse', 495),
  (0x6790, 'u1', 'RpmMode', 'Do the maps read a smoothed engine speed on roll-ons?', '1 at part load: yes, compare MapRPM', 133),
  (0x679C, 'f4', 'MapRPM', 'same', 'same', 133),
  (0x8558, 'f4', 'TqDown', 'Does the slow torque run-down cause a hang after a lift?', 'falls over about 1 s at 1500 rpm', 385)]),
 ('C', 'Overrun: coast in gear from 4000 rpm to idle, five times', 'Warm engine.', [
  (0x7C9A, 'u1', 'CutTier', 'When does the cut start and end?', '0 none, 1 or 2 part, 4 all injectors', 113),
  (0x5FB7, 'u1', 'CutEnd', 'Does a request from another unit end the cut?', '1 at the end of a cut: yes', 392),
  (0x7912, 'u1', 'RearTrim', 'Is the lean-step fuel correction ever armed?', '0 always: it never acts', 152),
  (0x77D8, 'f4', 'LeanStep', 'same', '-0.06 for a moment: it acts', 152),
  (0x89C8, 'f4', 'IdlePcor', 'Is the pressure correction behind a dip when coasting to a stop?', 'moves together with the dip: yes', 309),
  (0x89B8, 'f4', 'IdlePwant', 'same', 'wanted pressure, compare with MAP', 309)]),
 ('D', 'Highway, 10 minutes', 'Steady 65 to 75 mph, once with cruise control.', [
  (0x90A8, 'f4', 'CruiseW', 'How often do the Cruise maps apply?', '0 = Cruise, 1 = Non-Cruise', 219),
  (0x90BE, 'u1', 'CruiseReq', 'same', '1 = cruise maps asked for', 219),
  (0x6155, 'u1', 'CCtorque', 'Does cruise control ask for full torque on hills?', '1 = its torque request is active', 332),
  (0x60AC, 'f4', 'CCreq', 'same', 'size of the request', 332),
  (0x9184, 'f4', 'CamErr', 'How well do the cams follow?', 'near 0 when steady: good. A lasting error late in the drive: that cam or valve is slow', 413),
  (0x9288, 'f4', 'CamHold', 'same', 'hold duty, compare early and late in the drive', 413),
  (0x9FC9, 'u1', 'Rough', 'Does the engine come near the misfire limit?', 'counts in 200 turns; 0 is good', 331),
  (0x9FD1, 'u1', 'Mis1', 'Misfires of cylinder 1', '0 is good', 322),
  (0x9FD2, 'u1', 'Mis2', 'cylinder 2', '0 is good', 322),
  (0x9FD3, 'u1', 'Mis3', 'cylinder 3', '0 is good', 322),
  (0x9FD4, 'u1', 'Mis4', 'cylinder 4', '0 is good', 322)]),
 ('E', 'Warm idle, 3 minutes', 'After a drive, no A/C.', [
  (0x320C, 'f4', 'IdlT1', 'Is one cylinder weak? Timing trims of cylinder 1 to 4', 'one at its limit: look at that cylinder', 225),
  (0x3214, 'f4', 'IdlT2', 'same', 'same', 225), (0x321C, 'f4', 'IdlT3', 'same', 'same', 225), (0x3224, 'f4', 'IdlT4', 'same', 'same', 225),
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
 ('G', 'Knock: half pedal in top gear from 2600 to 3400 rpm, then a third-gear pull', 'Roll into it several times. Settles if a single logged knock is real or noise.', [
  (0x81AD, 'u1', 'KnkCnt1', 'Which cylinder knocks? The ECU keeps a count for each one; a knock between two log rows is not lost', 'cylinder 1, knocks since the ECU started, 254 then 0. Look at which one goes up when FBKC or FLKC steps down; the total says nothing, light load counts too (item 533)', 532),
  (0x81AE, 'u1', 'KnkCnt2', 'same', 'cylinder 2', 532),
  (0x81AF, 'u1', 'KnkCnt3', 'same', 'cylinder 3', 532),
  (0x81B0, 'u1', 'KnkCnt4', 'same', 'cylinder 4', 532),
  (0x7BE2, 'u1', 'KnkTrans', 'Is knock in a pull kept out of learning?', '1 while the engine gains speed: FBKC only', 473),
  (0x8234, 'u1', 'KnkHold', 'same', '1 = learning closed, FBKC answers; 0 = FLKC answers', 473),
  (0x8138, 'f4', 'KnkSig2', 'How close does the knock signal run to its threshold?', 'as in A', 411),
  (0x8154, 'f4', 'KnkThr2', 'same', 'as in A', 411),
  (0x81D0, 'u1', 'KnkG0', 'Is a single knock only the sensor gain stepping?', 'gain step of firing slot 0 (cylinder 1); a knock right after it changes: the step, not the engine', 532),
  (0x81D1, 'u1', 'KnkG1', 'same', 'gain step of firing slot 1 (cylinder 3); a knock right after it changes: the step, not the engine', 532),
  (0x81D2, 'u1', 'KnkG2', 'same', 'gain step of firing slot 2 (cylinder 2); a knock right after it changes: the step, not the engine', 532),
  (0x81D3, 'u1', 'KnkG3', 'same', 'gain step of firing slot 3 (cylinder 4); a knock right after it changes: the step, not the engine', 532),
  (0x81B6, 'u1', 'KnkR0', 'same', 'range offset of slot 0, 0 or 55', 532),
  (0x81B7, 'u1', 'KnkR1', 'same', 'range offset of slot 1, 0 or 55', 532),
  (0x81B8, 'u1', 'KnkR2', 'same', 'range offset of slot 2, 0 or 55', 532),
  (0x81B9, 'u1', 'KnkR3', 'same', 'range offset of slot 3, 0 or 55', 532)]),
 ('H', 'Boost and duty: full-throttle pulls in 20.19e', 'For the 80 against 90 % duty test, 6 or more pulls a side. Also a pull in air under 45 F (item 511).', [
  (0x620C, 'f4', 'MAPabs', 'Is there more boost at 90 % duty than at 80 %?', 'mmHg absolute; the standard channel stops at 18.4 psi', 516),
  (0x5C98, 'f4', 'DutyOut', 'same', 'final duty', 516),
  (0x5CC4, 'f4', 'DutyMax', 'same', 'limit in force; duty equal to it: the limit decides', 516),
  (0x5CAC, 'f4', 'DutyP', 'Does the correction act?', '0 all the time: it is off (target under 12 psi, item 530)', 516),
  (0x5CB0, 'f4', 'DutyI', 'same', 'same', 516),
  (0x5CA4, 'f4', 'BoostTgt', 'same', 'mmHg over the outside pressure', 516),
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
]
PLAIN = [
 ('One full-pedal pull with both wastegate duty tables at 0', 'What pressure does the wastegate spring hold? No map goes below it', 530),
 ('A full pull in air under 45 F', 'Does the smaller duty limit cost spool?', 511),
 ('A normal summer drive with the car as it is', 'Is the light load tilt the season or a change to the car?', 528),
]
PARKED = [
 ('Engine off, key on', 0x2060, 'u1', 'Has the ECU ever had an internal fault?', '0 = none since the battery was connected; else read 12 bytes per entry from `0xFFFF2064`', 372),
 ('Engine off, key on', 0x6C4C, 'u1', 'Has a self-test ever failed?', '128 or more = a stored fault number; `0xFFFF6C4D` is the second', 321),
 ('Right after a hard drive, before key-off', 0x5BAE, 'u1', 'Did the ECU run out of time? 13 bytes', 'all 0 = never', 398),
 ('After any flash, before a drive', 0xA374, 'u1', 'Are all code tests finished?', '0 = yes', 344),
 ('With a misfire code, before clearing', 0x259C, 'f4', 'Where did it misfire?', 'rpm; load % at `0xFFFF25A4`, coolant at `0xFFFF25AC`', 342),
 ('When logged speed stands at 6.2 mph', 0x5E40, 'u1', 'Is it the network fault?', '1 = yes; needs a restart', 388),
 ('When the CRUISE lamp blinks', 0x20DA, 'u1', 'Why is cruise refused?', 'reason number, see item 287', 333),
 ('Once, before the first RAM patch', 0xB740, 'f4', 'Is the free RAM really unused?', '0, and `0xFFFFB900`, `0xFFFFBC00`, `0xFFFFBEF0` too', 472),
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
         'One list of every open question that needs a log or a parked read (items 106 to 595). Made by `scripts/trace/car_log_groups.py`; edit the list there.', '',
         f'**How to use it.** One group per drive. `logs/logcfg.txt` asks for {BASE + KNOCK} of {LIMIT} bytes (item 386) since the "Knock" block came in, so {ROOM} are left. '
         f'**Fit as they are:** {", ".join(g[0] for g in G if size(g) <= ROOM)}. **Take the whole "Knock" block ({KNOCK} bytes) out of `logcfg.txt` first:** {", ".join(g[0] for g in G if size(g) > ROOM)}. '
         'For G it is easier to leave the block in and paste only KnkCnt1 to KnkCnt4 and KnkTrans (5 bytes); the rest of G is the block itself. Ready-to-paste channels: `logs/logcfg_car_groups.txt`. None of these channels has been tried on the car.', '',
         '**Start with A.** It checks whether code P0108 cuts the boost in a pull (items 358 and 418), the one finding that can cost power.', '']
    for k, name, how, rows in G:
        o += [f'## {k}. {name}', '', f'{how} {size((k, name, how, rows))} bytes.', '', '| Address | Type | Channel | Question | What the answer means | Item |', '|---|---|---|---|---|---|']
        o += [f'| `0xFFFF{a:04X}` | {({"f4": "float", "u2": "16 bit", "u1": "byte"})[t]} | {c} | {q} | {m} | {i} |' for a, t, c, q, m, i in rows] + [''] + ([AFTER[k], ''] if k in AFTER else [])
    o += ['## Drives that need no extra channel', '', '| Drive | Question | Item |', '|---|---|---|'] + [f'| {a} | {q} | {i} |' for a, q, i in PLAIN] + ['']
    o += ['## Parked reads', '', '| When | Address | Type | Question | What the answer means | Item |', '|---|---|---|---|---|---|']
    o += [f'| {w} | `0xFFFF{a:04X}` | {({"f4": "float", "u1": "byte"})[t]} | {q} | {m} | {i} |' for w, a, t, q, m, i in PARKED]
    o += ['', '## Not on this list', '', 'How it feels, sensor and wiring faults, and anything a dyno or a wideband decides. Those are in `open-issues.md`.', '']
    return '\n'.join(o)


def cfg():
    o = ['; Channels for docs/car-log-list.md, one group per drive.  Paste ONE group into logcfg.txt, "type = ssmcan" part, above the TRIGGER section.',
         f'; logcfg.txt has {ROOM} bytes left.  Groups {", ".join(g[0] for g in G if size(g) > ROOM)} fit only after its "Knock" block is taken out (item 608).',
         '; Not yet tried on the car.  Made by scripts/trace/car_log_groups.py (item 443).', '']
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
