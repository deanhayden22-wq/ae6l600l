# The first drives with 20.19g, one page

Item 996. Everything here is a forecast or comes from older logs: no log of 20.19g exists yet. Values read "20.19g → 20.19f".

## Before the flash

* **Four files have had the name 20.19g. Flash only the one on `main`** (sha256 starts `2434179d4b43`, commit fb8cf11). In ECUFlash, "Requested Torque (Accelerator Pedal) SI-DRIVE Sport" at 3600 rpm and 44 % must read **316.5**.
* After it an OBD app should show the check number `739D B4AC` (items 1108 and 1225).
* Learned fuel starts at 0. Drive 10 minutes of mixed roads before judging the mixture (`after-a-flash.md`, item 985), and about a minute at 75 to 80 mph (over 40 g/s) before judging it in boost (item 1115).

## Drive

| Drive | Shows | How much |
|---|---|---|
| One normal drive of an hour, warm | airflow curve, fuel after a cut, fans, whether every edit is in | once |
| Normal driving with half pedal presses | knock after a press (the throttle and tip-in edits) | 2 to 4 minutes at 37 to 66 % pedal, about 8 hours or more of driving |
| 3rd gear from 50 mph, **steady 20 to 24 % pedal** to about 60, lift, again. Best uphill, where the limit allows it | the added timing | 2 to 4 s each time, 2.5 minutes in all, over several drives |
| Gear changes as they come | the cam edit | about 100 through 1800 to 3200 rpm, some 5 hours |

## Read

One command for everything, short answer first (item 1276):

```bash
python3 scripts/after_a_drive.py "logs/<folder>"
```

It starts with what means stop and look (boost over 20 psi, FBKC at −2.8, learning under 1.0, lean under load, duty off under boost, coolant over 225 °F; item 1292). A line "fault modes" says whether a stored code was changing the engine (item 1723). Then it runs the scripts below and looks at the warm idle. Log with the `logs/logcfg.txt` of item 1277: it now has the air conditioning, throttle-closed, neutral and clutch switches, at the same speed.

```bash
python3 scripts/check_19g.py "logs/<folder>"
```

It says which file is in the car, whether each edit shows, and how often it knocks where the new throttle acts.

```bash
python3 scripts/knock_or_noise.py "logs/<folder>"
```

It says whether knock in the first second after a press is real or a threshold that sank in the fuel cut (item 1209). It needs about an hour of mixed driving with `logs/logcfg.txt` as it is. `scripts/which_cylinder.py` reads the same logs and names the cylinder behind each knock (item 1221), and `scripts/loud_cylinder.py` says whether one cylinder is loud all the time, which FBKC does not show (item 1790).

**Warm idle to compare with** (20.19e, air conditioning off, 41 minutes, item 1263): timing 11.9 degrees, airflow 3.8 g/s, plate 2.0 %, AFL +1.6 %. Airflow over 4.75 g/s at a warm idle means the air conditioning is on (item 1258); the fuel trim is then about 5 to 7 % lower, which is normal. The new airflow curve of 20.19g does not change anything at idle, so these should read the same.

## What to put back, and when

Put back **one** edit at a time, as a new rev with a new name. They share no byte (checked), so each can go alone.

| You see | Put back |
|---|---|
| Knock steps at 37 to 66 % pedal, 2600 to 5000 rpm: **6 in 60 s, 10 in 120 s or 16 in 240 s** of that driving (before: about 2.5 a minute) | **More throttle** first. Only if that does not help, the tip-in pull (items 987, 990) |
| FLKC falling by 1.0 at once at 3900 to 5300 rpm, load 1.4 to 2.1, **twice** | **Added timing** (items 632, 643) |
| Wideband leaner than FFB at 3.1 to 3.5 V in open loop | **Airflow curve** (item 623) |
| A stumble, or 15.5 and leaner for 0.2 s **later than 1 s** after coming back on the pedal, in more than 1 of 20 cuts | **Less fuel after a cut** (item 989) |
| Fans that never stop at a warm idle with the A/C off | not the limits: the coolant gets well under them (item 988). Look for another cause |
| More knock after gear changes than 1 in 50 | not expected from less cam (items 968, 981). Look at the other edits first |

Knock steps bunch from 0.5 to 1 s after every press, in every tune (item 1205), and on the highway they come while load is rising, six times as often when it rises fast (item 1224). Most come too late for noise left over from the fuel cut (items 1212, 1218), so treat them as knock until `knock_or_noise.py` says otherwise. More throttle probably makes load rise faster (inferred), one more reason to put it back first. The limits above count the same driving as before, so they stay right. Steps later than 1 s after the press weigh more. A time in the log cannot tell the throttle from the tip-in edit (item 994). The timing half of the December plan is no answer to knock after a press: it reaches a third of those (item 1202).

## The values

**More throttle.** Two sets that belong together. "Requested Torque (Accelerator Pedal)", the same in all three SI-DRIVE maps, rpm by pedal %:

| rpm | 37 | 44 | 52 | 58 | 64.3 | 71.4 |
|---|---|---|---|---|---|---|
| 2800 | 301.8 → 298 | 313 → 308 | 317.2 → 312.5 | 318.8 → 315 | 320.4 → 317.7 |  |
| 3200 | 302.9 → 297 | 316.4 → 307 | 319.2 → 311.5 | 321.7 → 316 | 323.4 → 319 |  |
| 3600 | 303.4 → 296 | 316.5 → 306.5 | 320.7 → 310.6 | 323.5 → 315 | 324.8 → 319 | 325.7 → 325 |
| 4000 | 302.5 → 295 | 315.5 → 306 | 319.3 → 309.8 | 321.9 → 314 | 323.9 → 319 |  |
| 4400 | 299.3 → 290.7 | 314.6 → 304.6 | 318.6 → 308.4 | 321 → 313.5 | 323.3 → 318.7 |  |
| 4800 | 291.6 → 287 | 308.2 → 303 | 311.9 → 306.7 | 316.3 → 312 | 319.8 → 318 |  |

"Target Throttle Plate Position", Cruise and Non-Cruise alike, rpm by torque ratio:

| rpm | 0.78 | 0.86 | 0.91 | 0.96 | 0.98 | 0.99 |
|---|---|---|---|---|---|---|
| 2400 |  |  | 32 → 29.83 | 41 → 37.35 | 48 → 42.4 | 55 → 47.48 |
| 2800 |  |  | 34 → 31.55 | 45 → 40.19 | 52 → 45.79 | 59 → 51.39 |
| 3200 |  |  | 33 → 31.98 | 43 → 40.97 | 50 → 46.87 | 57 → 52.76 |
| 3600 | 21.5 → 20.47 | 25.4 → 24.43 |  |  |  |  |
| 4000 | 22.1 → 21.1 | 25.5 → 24.86 |  |  |  |  |

**Tip-in timing pull.** Raw numbers without a table in ECUFlash: `0x0D2C9C` and `0x0D2CA4`, 0.5 → 1.0.

**Added timing.** All four base timing maps alike, rpm by load:

| rpm | 1.44 | 1.67 | 1.9 |
|---|---|---|---|
| 4000 |  | 16.21 → 15.51 | 14.1 → 13.75 |
| 4400 | 16.91 → 16.56 | 16.91 → 15.86 | 15.16 → 14.45 |
| 4800 | 17.62 → 17.27 | 17.62 → 16.56 | 15.86 → 15.16 |
| 5200 |  | 17.62 → 17.27 | 16.21 → 15.86 |

**Airflow curve.** "MAF Sensor Scaling", volts: 2.83 V 69.40 → 71.11, 3.15 V 104.60 → 106.72, 3.26 V 120.20 → 122.41, 3.52 V 158.50 → 163.45.

**Less cam.** Both intake cam maps alike, rpm by load:

| rpm | 1 | 1.1 | 1.2 | 1.3 |
|---|---|---|---|---|
| 1600 |  | 11.92 → 13.89 | 12.29 → 13.89 | 12.79 → 14.23 |
| 1900 | 12.73 → 13.97 | 10 → 13.95 | 10.75 → 13.95 | 11.75 → 14.61 |
| 2200 | 12.5 → 15 | 10 → 14 | 10.75 → 14 | 11.75 → 15 |

**Less fuel after a cut.** Raw numbers: `0x0CC410`, `0x0CC414`, `0x0CC418`, `0x0CC41C`, 0.07 → 0.15.

**Fans.** "Radiator Fan Modes A (ECT)": 190.40 → 195.80, 197.60 → 203.00, 195.80 → 201.20, 201.20 → 206.60. "Modes B": 190.40 → 204.80, 197.60 → 212.00, 195.80 → 210.20, 201.20 → 215.60.

The list comes from `scripts/trace/put_back_19g.py`, which also checks that putting all of it back gives 20.19f.
