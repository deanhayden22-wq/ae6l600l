# When one sensor fails: which code, how fast, and what the engine does

From the whole program run in the emulator with 20.19e, one sensor wire at 0 V or 5 V at a time (item 467, `scripts/trace/emu_sensor_failures.py`).
20.19c gives the same. Not tried on the car.

| Sensor | Code at 0 V / 5 V | After about | At full pedal in 4th, 3500 rpm, 14.6 psi |
|---|---|---|---|
| MAP | P0107 / P0108 | 0.6 s | wastegate duty 0; pressure is estimated |
| MAF | P0102 / P0103 | 0.6 s | load comes from the MAP sensor; injector time 13.9 to 16.1 ms (richer), timing −1.5° |
| Coolant | P0117 / P0118 | 1 / 2 s | the program uses 70 °C and gives 10 % more fuel, at cruise too from about 2800 rpm (item 907) |
| Intake air | P0112 / P0113 | 1.5 s | the program uses 20 °C |
| Throttle plate, either one | P0122 / P0123, P0222 / P0223 | 0.02 s | throttle motor off, plate goes to its spring position, fuel cut |
| Pedal, either one | P2122 / P2123, P2127 / P2128 | 0.03 to 0.1 s | pedal held at 15 % at most, throttle motor stays on, fuel cut at 3500 rpm |
| Knock | P0327 / P0328 | 1.0 s | FBKC fixed at −5.0; timing 14.4° to 4.1° |
| Tumble valve position, either side | P2016 / P2017, P2021 / P2022 | 0.5 s | duty 0 for 0.06 s and FBKC to −5.0 for a moment (0 V only), then normal. With a motor code as well: see below |
| Speed sensor, or no data from the network (item 478) | flags `0xFFFF9704`, `0xFFFF971C` | | below 5080 rpm nothing here; above it the pedal is cut: 54 % at 5400 rpm, 20 % from 5800, in every gear |
| Air pump pressure | P2432 / P2433 (off in the tune) | 0.6 s | nothing in the tune; in stock wastegate duty 0 |

**Tumble valve codes at full pedal (item 468)**

| Codes | Boost |
|---|---|
| P2006, P2007 (stuck shut), P2008, P2009, P2011, P2012 (motor line) | wastegate duty 0 and FBKC −5.0 while a valve reads shut |
| P2004, P2005 (stuck open), P2016, P2017, P2021, P2022 (sensor) | normal; lost if a motor code is there as well |

**How to use it on a log**

`python3 scripts/fault_modes.py LOG.csv` looks for these marks and the rest of item 1721.
**The log shows the broken wire, not the substitute:** coolant and intake air read 248 °F at 0 V and −40 °F at 5 V (item 1726).
FBKC stands at −5.0 only over load 0.95 (stock 0.75); at light load it is 0 with the same code.

* FBKC stuck at exactly −5.0 under load: knock sensor (or tumble valve) code, not knock.
* In that state the timing has no knock advance and no FLKC either (`0x044296`), although the log still shows their usual values.
* Wastegate duty 0 with the pedal down: look for a MAP or tumble valve code first.
* Load that no longer follows MAF: MAF code.

**A plug that drops out for a moment (item 469)** sets no code below about 0.5 s (throttle plate: 28 ms, pedal: 0.1 s), but at full pedal:

* **MAP:** no fuel for some 30 ms, then up to 1.9 times the fuel, rich for 1 to 1.5 s with MAF and load steady.
* **MAF:** load and fuel fall, timing rises by 2° (20 ms) to 15° (400 ms).
* No log of the car shows either: `python3 scripts/trace/drop_out_search.py logs` looks for them.

**A sensor that reads a little wrong (item 470)** sets no code. At full pedal, before any oxygen sensor correction:

| Off by | Fuel | Timing | Boost |
|---|---|---|---|
| MAF volts ±1.5 % (0.04 V) | ±3.5 % | ∓0.4° | |
| MAF volts −5 / +5 % | −18 / +17 % | +2.6 / −1.7° | |
| MAP reads 2 % high / low | none | none | duty 63 to 47 / to 74 |
| Intake air 8 °C hot / cold | none | −0.5 / +0.7° | |
| Coolant 95 °C instead of 90 °C | none | −1.0° | |
| Battery reads 5 % low | +0.6 % (cruise +4 %) | none | |

**Limits.** A sensor that drifts but stays between its limits sets none of these. How the car
slows down is not part of the run.
