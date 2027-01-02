# Tables worth a definition

Six tables no definition names, out of 823 tried (corrections items 636, 644 to 651). They do something in driving and have a use. Made from ROM bytes by
`scripts/trace/emu_tables_worth_a_definition.py --write`; every value was checked with the program's own lookup. None was tried on the car. This is a list, not advice to edit.

Value shown = stored number × scale + offset. Type and order are big-endian, as in the other tables.

## Small Pulse Factor

Below 4000 rpm and 600 us the pulse is multiplied by this; the one table to look at when new injectors run rich or lean at very small pulses. Items 414. Same in stock and tune.

| | |
|---|---|
| Record | `0x0AC760` |
| Data | `0x0CD078`, uint8, 8 values |
| Scale, offset | 0.0078125, 0.0 |
| Unit | factor on the injector pulse |
| Axis | `0x0CD058`, float32: injector pulse before the factor, us |

| 300 | 350 | 400 | 450 | 500 | 550 | 600 | 650 |
|---|---|---|---|---|---|---|---|
| 1.266 | 1.164 | 1.102 | 1.055 | 1.023 | 1.008 | 1 | 1 |

## Cold Factor of the Transient Fuel

The extra fuel for rising pressure is multiplied by this while the engine is not yet warm, most of all in vacuum. Items 649, 650. Same in stock and tune.

| | |
|---|---|
| Record | `0x0AD810` |
| Data | `0x0D1104`, uint16, 3 rows of 16 |
| Scale, offset | 0.00048828125, 0.0 |
| Unit | factor |
| Axis | `0x0CC624` and `0x0D10F8`, float32: coolant C; manifold pressure in mmHg absolute divided by 100, so 5, 7 and 10 are 500, 700 and 1000 mmHg |

| | -40 | -30 | -20 | -10 | 0 | 10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 | 90 | 100 | 110 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **5** | 12.11 | 11.91 | 11.72 | 11.52 | 9 | 8 | 7 | 6 | 5.5 | 5 | 4.5 | 4 | 2.7 | 1 | 1 | 1 |
| **7** | 7.266 | 7.148 | 7.031 | 6.914 | 6 | 5.5 | 5 | 4.5 | 4.2 | 4 | 3.7 | 3.1 | 2.2 | 1 | 1 | 1 |
| **10** | 2.422 | 2.383 | 2.344 | 2.305 | 1.9 | 1.75 | 1.7 | 1.65 | 1.6 | 1.5 | 1.4 | 1.3 | 1.2 | 1 | 1 | 1 |

## Transient Fuel by Pressure Change

Extra or less fuel when manifold pressure rises or falls. Items 644, 649. Same in stock and tune.

| | |
|---|---|
| Record | `0x0ACCA8` |
| Data | `0x0CDB0C`, uint16, 13 values |
| Scale, offset | 0.00048828125, -16.0 |
| Unit | addend, 0 = none |
| Axis | `0x0CDAD8`, float32: change of manifold pressure over two passes, mmHg divided by 100 |

| -1.2 | -1 | -0.8 | -0.3 | -0.2 | -0.1 | 0 | 0.1 | 0.2 | 0.3 | 0.8 | 1 | 1.2 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| -0.2998 | -0.2998 | -0.25 | -0.25 | -0.1401 | -0.0498 | 0 | 0.0498 | 0.2202 | 0.3999 | 0.8999 | 2 | 2 |

## Tip-in Timing Pull

How deep timing is pulled for a moment after a press; 20.19g halves it with the numbers 0x0D2C9C and 0x0D2CA4 instead. Items 224, 629, 644. Same in stock and tune.

| | |
|---|---|
| Record | `0x0ADEA8` |
| Data | `0x0D3598`, uint8, 8 values |
| Scale, offset | 0.3515625, -45.0 |
| Unit | degrees |
| Axis | `0x0D3578`, float32: throttle step |

| 0 | 12.5 | 25 | 37.5 | 50 | 62.5 | 75 | 87.5 |
|---|---|---|---|---|---|---|---|
| -24.96 | -15.12 | -15.12 | -15.12 | -15.12 | -15.12 | -15.12 | -15.12 |

## Cam Target Factor by Coolant

The intake cam target is multiplied by this. Items 127, 636. Same in stock and tune.

| | |
|---|---|
| Record | `0x0AF764` |
| Data | `0x0DA240`, uint8, 16 values |
| Scale, offset | 0.0078125, 0.0 |
| Unit | factor |
| Axis | `0x0DA200`, float32: coolant C |

| -40 | -30 | -20 | -10 | 0 | 10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 | 90 | 100 | 110 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |

## Cold Start Retard, Air Needed

The retard of a cold start ends after this much air. Items 464. Same in stock and tune.

| | |
|---|---|
| Record | `0x0AAF5C` |
| Data | `0x0C3994`, uint16, 16 values |
| Scale, offset | 2.0, 0.0 |
| Unit | grams of air since the start |
| Axis | `0x0C3954`, float32: coolant at the start, C |

| -40 | -30 | -20 | -10 | 0 | 10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 | 90 | 100 | 110 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1240 | 1170 | 1100 | 1040 | 980 | 570 | 280 | 266 | 250 | 210 | 210 | 210 | 210 | 210 | 210 | 210 |

## Left out on purpose

* The 18 tables of the torque self-test (item 644): a change gives P0606.
* `0x0ACB54` and `0x0ACB68`: already in ECUFlash as rows 2 and 3 of "Tau Input A Rising Load Activation" (item 433).
* Pedal scale `0x0AB134`, idle air and idle timing tables: they work, and an error there shows at every stop.
* `0x0AD440`, which cylinders are cut: bit patterns, not numbers.
