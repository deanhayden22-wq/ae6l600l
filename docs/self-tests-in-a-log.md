# Which ECU self tests change fuel, air or timing, and how they look in a log

Most self tests only watch. These are the ones that do something (item 1752, tune 20.19c to g).

## While driving: two

| Test | When | What it does | In the log |
|---|---|---|---|
| Front oxygen sensor | steady warm cruise: 40 km/h, 1000 to 4000 rpm, 10 to 40 g/s, from about 3 minutes after the start (254) | swings fuel 3 % up and down around the AFC of that moment, 0.5 s each way; AFL does not learn | AFC jumps 5 to 6 % twice a second, for 3 s, at most 8. Found in 109 of 141 logs, 1.0 % of the time it could run |
| Rear oxygen sensor | after a lift with fuel cut of over 5 s (932, 1732) | keeps the mixture aim 0.06 richer for up to 140 s. Ends at once when the rear sensor shows rich; the next short lift cuts it to 42 s at most | AFR about 0.9 richer than the target table, IAM, FBKC and FLKC untouched |

Neither moves timing, throttle, boost or the cams.

**In a review:** leave rows with the first one out of an AFC average, and do not correct the fuel table for the second.

## After the engine is switched off

| Test | What you notice |
|---|---|
| Throttle return spring (261) | the throttle moves for about 4 s: not a fault |
| Throttle closed stop (246) | the plate is pressed shut; the value is used at the next start |
| Tank leak (354) | a small pump runs for 10 to 23 minutes, hours later |

## Only with a scan tool

Tank leak test (384), fans, air pump and the output tests. With the output test on, wastegate duty is 0 or 100.

## In the program, but never active in this tune

| Test | Why not |
|---|---|
| Catalyst P0420 (356) | code switched off, so the test never starts |
| Tank vapour flow P0441 (357) | the same |
| Injector or coil off for the misfire test (325) | its settings are 0 |

## Looks like a test, is not one

* 15 % more fuel (7 % in 20.19g) after each fuel cut: for the catalyst (220).
* Timing 0 to 4 after a cold start: cold-start retard (464).
* FBKC fixed at −5.0, duty 0, pedal capped: a stored fault, see [`sensor-failures.md`](sensor-failures.md).
