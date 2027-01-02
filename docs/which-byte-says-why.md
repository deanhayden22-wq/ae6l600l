# Which byte says why

One page by symptom (corrections item 885). Made by `scripts/trace/emu_which_byte_says_why.py`; edit the list there.

The ECU keeps a reason for most of what it does. Find the symptom, then log or read that address. "Parked" values are kept and need one read with the key on. Nothing here needs a log today.

The meaning comes from the code and the emulator. Few of these have been watched on the car.

## Less torque than the pedal asks for

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF5FB5` | byte | in a log | not 0 = another control unit caps the torque request | 221 |
| `0xFFFF5FB9` | byte | in a log | the same question, second flag; log it beside the one above | 821 |
| `0xFFFF2438` | u16 | parked | delay of the front lambda sensor, ms; 424 is the limit. Valid when byte `0xFFFF2470` is 0 | 810 |
| `0xFFFF250E` | byte | parked | which throttle or pedal sensor failed, kept even when no code is left | 809 |
| `0xFFFF2510` | byte | parked | the same | 809 |

## Boost under target at full pedal

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF5C98` | float | in a log | wastegate duty sent | 835 |
| `0xFFFF5CC4` | float | in a log | duty limit in force. Equal to the duty: the limit decides | 835 |

## Throttle does not follow

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF9760` | u16 | in a log | counts while the plate stands too far open; P2119 at the limit in u16 `0xFFFF9770` | 832 |
| `0xFFFFA378` | u16 | in a log | counts while the plate does not follow; 125 = P2119 | 825 |
| `0xFFFF6300` | float | in a log | throttle sensor 1; compare with the next at steady throttle | 836 |
| `0xFFFF6304` | float | in a log | throttle sensor 2; a growing gap is the early sign of a failing sensor | 836 |
| `0xFFFF3204` | float | parked | must be 0; anything else takes that many degrees off the timing | 842 |

## One cylinder drops out or runs rough

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF9FBE` | u16 | in a log | rough firings, one counter per cylinder; the next three are `9FC0`, `9FC2`, `9FC4`. Even and near 0 is good | 813 |
| `0xFFFF9FAA` | u16 | in a log | misfires in 1000 turns; the code comes at 17 | 840 |
| `0xFFFFA22D` | byte | in a log | injector 1 line; the next three bytes are 2 to 4. 1, 2 or 3 = wiring or driver | 812 |
| `0xFFFFA239` | byte | in a log | coil 1 line; the next three bytes are 2 to 4. The same | 812 |
| `0xFFFF25B4` | float | parked | engine speed at the last stored misfire | 841 |
| `0xFFFF25BC` | float | parked | load at the last stored misfire | 841 |
| `0xFFFF25C4` | float | parked | coolant at the last stored misfire | 841 |

## Mixture code or odd fuel

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF97DC` | byte | in a log | passes toward P0171 (lean); 39 make one count, 5 counts set the code | 824 |
| `0xFFFF97DD` | byte | in a log | the same for P0172 (rich) | 824 |
| `0xFFFFAF2F` | byte | parked | 1 = first lean failure noted in this drive | 832 |
| `0xFFFFAF30` | byte | parked | 1 = first rich failure noted in this drive | 832 |
| `0xFFFF78A3` | byte | in a log | log it if learned fuel does not move on a hot day | 817 |

## Cams

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF91D7` | byte | in a log | why a cam moves or does not | 805 |
| `0xFFFF9184` | float | in a log | error of cam 1, degrees; positive = behind | 846 |
| `0xFFFF9188` | float | in a log | error of cam 2 | 846 |
| `0xFFFF9244` | float | in a log | the target | 846 |

## Lost crank or cam signal

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF4192` | byte | in a log | 255 in a healthy drive; less = the crank signal was lost for a moment | 830 |
| `0xFFFF4193` | byte | in a log | 1 = crank position lost now | 830 |
| `0xFFFF44E8` | byte | in a log | pulses of cam signal 1; the next three bytes are the others. One that stands still is lost | 831 |
| `0xFFFF44E4` | byte | in a log | verdict for cam signal 1; the next three are the others. 0 right, 1 too few, 2 too many, 3 not known yet | 831 |

## Cruise control will not switch on

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF24A4` | byte | parked | kept fault: the two brake contacts disagree | 811 |
| `0xFFFF24E4` | byte | parked | kept fault: a stuck button | 811 |
| `0xFFFF95C0` | byte | in a log | times one brake contact came late; the next three bytes are the other cases. 8 sets the kept fault | 824 |

## Cooling and idle

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFF8E0F` | byte | in a log | which rule drives the fans: 4 normal, 3 a sensor fault (both full), 1 or 2 a scan-tool test, 0 shutting down | 820 |
| `0xFFFFA8B4` | float | in a log | on a cold drive, beside float `0xFFFFA8AC`: health of the thermostat | 828 |
| `0xFFFF87EC` | float | in a log | base idle air in use on a cold idle; beside coolant | 845 |
| `0xFFFF87A0` | float | in a log | idle air asked for; beside float `0xFFFF88FC`, the floor in gear | 834 |

## After a flash

| Address | Type | When | What it says | Item |
|---|---|---|---|---|
| `0xFFFFA5D6` | u16 | parked | must stay 0; 32 = P0605, a ROM region checks wrong | 827 |
| `0xFFFFA5D2` | u16 | parked | which region | 827 |
| `0xFFFFA5D4` | u16 | parked | climbs to 125 when all is good | 827 |
