# Which number is in charge at full pedal

From 2000 to 6800 rpm, by gear, for 20.19c and 20.19e (corrections item 465, 2026-12-30). Made by `scripts/trace/emu_full_pedal_limits.py`:
the whole ECU program runs with the pedal at 100 %, and one table at a time is moved to see what follows it.

**What is assumed:** warm engine, 14.6 psi atmosphere, 30 C intake air, IAM 1.0, no knock correction, no codes. Boost is put at its target, or 5 psi short of
it for one second. Airflow is 0.095 load per psi absolute, as in the pulls of the 8-8 log. So these are the numbers the ECU **asks for**, not what the engine does.

**Run again 2026-12-31 (item 579):** all 60 rows come out the same. What the tables leave out:

* **Injectors.** In 20.19e at 80 °F they feed 19 psi at 5600 rpm and 15.5 at 6000 to 6400 when 100 % open. The target is 18.1 and 17.1 to 15.1, so at 6000 and 6200 rpm the ECU asks for more than they give (519, 525).
  At 30 °F it is 2.0, 4.4 and 2.6 psi too much at 5600, 6000 and 6400 (546).
* **Mixture in a real pull** is 10.3 to 10.9: rising load adds fuel, gone after 2 s (556).
* **Air temperature.** Cold air under 50 °F takes duty away (511). Hot air does not lower timing from 4000 rpm up (551).
* **Real boost** follows a falling target 0.8 to 1.9 psi late (525).

**Read it like this**

* Torque request: 2nd and 3rd gear follow the Sport map. From 4th up "Requested Torque Limit A" (350) holds it, up to 6000 rpm in 20.19c and 6200 in 20.19e.
* Boost target: always "Target Boost_", read at that torque request.
* Mixture: always "Primary Open Loop Fueling (KCA Alternate Mode)". Timing: always base timing + "Knock Correction Advance Max".
* Duty with boost on target: "Initial Wastegate Duty_" plus a small learned part.
* Duty with boost short: "Max Wastegate Duty_" or the cap of 80 where the last column says so. There a higher initial duty or gain changes nothing.
* At 2000 rpm, and at 2400 from 4th gear up, the target is under 12 psi: boost error is ignored and duty is the initial table alone.
* 20.19c lets go early: the request falls from 360 at 6000 rpm to 215 at 6200 and 70 at 6400. 20.19e holds 350 to 6400 and falls to 70 at 6700.
  The fuel cut comes after that, at 6700 rpm.

### 20.19c, 2nd and 3rd gear

| rpm | torque request | boost target, psi | duty at target | duty 5 psi short | mixture, AFR | timing | request set by | duty 5 psi short set by |
|---|---|---|---|---|---|---|---|---|
| 2000 | 360 | 7.4 | 78 | 78 | 12.6 | 10 | Sport map | Initial WGDC + boost error |
| 2400 | 363 | 13.4 | 75 | 80 | 12.0 | 10 | Sport map | cap 80 |
| 2800 | 381 | 18.1 | 74 | 80 | 11.6 | 9 | Sport map | cap 80 |
| 3200 | 383 | 20.1 | 70 | 80 | 11.1 | 10 | Sport map | cap 80 |
| 3600 | 379 | 20.1 | 67 | 77 | 10.9 | 10 | Sport map | Max WGDC |
| 4000 | 376 | 22.1 | 66 | 73 | 10.9 | 10 | Sport map | Max WGDC |
| 4400 | 372 | 22.1 | 66 | 73 | 10.9 | 10 | Sport map | Max WGDC |
| 4800 | 369 | 22.1 | 66 | 74 | 10.9 | 10 | Sport map | Max WGDC |
| 5200 | 365 | 21.6 | 65 | 74 | 11.0 | 11 | Sport map | Max WGDC |
| 5600 | 360 | 20.6 | 66 | 75 | 11.0 | 13 | Sport map | Max WGDC |
| 6000 | 360 | 18.6 | 65 | 75 | 11.0 | 15 | Sport map | Max WGDC |
| 6200 | 215 | 15.1 | 28 | 35 | 11.0 | 18 | Sport map | Max WGDC |
| 6400 | 70 | 1.1 | 0 | 0 | 11.4 | 23 | Sport map | Max WGDC |
| 6600 | 70 | 1.1 | 0 | 0 | 11.3 | 23 | Sport map | Max WGDC |
| 6800 | 70 | 1.1 | 0 | 0 | 11.3 | 23 | fuel cut | Max WGDC |

### 20.19c, 4th and 5th gear

| rpm | torque request | boost target, psi | duty at target | duty 5 psi short | mixture, AFR | timing | request set by | duty 5 psi short set by |
|---|---|---|---|---|---|---|---|---|
| 2000 | 350 | 6.3 | 75 | 75 | 12.7 | 10 | Torque Limit A | Initial WGDC + boost error |
| 2400 | 350 | 9.3 | 75 | 75 | 12.2 | 11 | Torque Limit A | Initial WGDC + boost error |
| 2800 | 350 | 17.1 | 75 | 80 | 11.6 | 10 | Torque Limit A | cap 80 |
| 3200 | 350 | 20.1 | 70 | 78 | 11.1 | 10 | Torque Limit A | Max WGDC |
| 3600 | 350 | 20.1 | 65 | 74 | 10.9 | 10 | Torque Limit A | Max WGDC |
| 4000 | 350 | 20.1 | 60 | 71 | 10.9 | 11 | Torque Limit A | Max WGDC |
| 4400 | 350 | 20.1 | 59 | 71 | 10.9 | 11 | Torque Limit A | Initial WGDC + boost error |
| 4800 | 350 | 20.1 | 59 | 70 | 10.9 | 11 | Torque Limit A | Initial WGDC + boost error |
| 5200 | 350 | 20.1 | 58 | 69 | 11.0 | 12 | Torque Limit A | Initial WGDC + boost error |
| 5600 | 350 | 20.1 | 57 | 68 | 11.0 | 13 | Torque Limit A | Initial WGDC + boost error |
| 6000 | 350 | 18.6 | 56 | 67 | 11.0 | 15 | Torque Limit A | Initial WGDC + boost error |
| 6200 | 215 | 15.1 | 29 | 35 | 11.0 | 18 | Sport map | Max WGDC |
| 6400 | 70 | 1.1 | 0 | 0 | 11.4 | 23 | Sport map | Max WGDC |
| 6600 | 70 | 1.1 | 0 | 0 | 11.3 | 23 | Sport map | Max WGDC |
| 6800 | 70 | 1.1 | 0 | 0 | 11.3 | 23 | fuel cut | Max WGDC |

### 20.19e, 2nd and 3rd gear

| rpm | torque request | boost target, psi | duty at target | duty 5 psi short | mixture, AFR | timing | request set by | duty 5 psi short set by |
|---|---|---|---|---|---|---|---|---|
| 2000 | 360 | 7.4 | 78 | 78 | 12.6 | 10 | Sport map | Initial WGDC + boost error |
| 2400 | 363 | 13.4 | 75 | 80 | 12.0 | 10 | Sport map | cap 80 |
| 2800 | 381 | 18.1 | 74 | 80 | 11.6 | 9 | Sport map | cap 80 |
| 3200 | 383 | 18.1 | 69 | 80 | 11.1 | 10 | Sport map | cap 80 |
| 3600 | 379 | 18.1 | 64 | 75 | 10.9 | 10 | Sport map | Max WGDC |
| 4000 | 376 | 18.1 | 59 | 71 | 10.9 | 11 | Sport map | Initial WGDC + boost error |
| 4400 | 372 | 18.1 | 59 | 71 | 10.9 | 11 | Sport map | Initial WGDC + boost error |
| 4800 | 369 | 18.1 | 60 | 70 | 10.9 | 11 | Sport map | Initial WGDC + boost error |
| 5200 | 365 | 18.1 | 59 | 71 | 11.0 | 12 | Sport map | Initial WGDC + boost error |
| 5600 | 360 | 18.1 | 59 | 70 | 11.0 | 13 | Sport map | Initial WGDC + boost error |
| 6000 | 360 | 17.1 | 59 | 70 | 11.0 | 15 | Sport map | Max WGDC |
| 6200 | 355 | 16.1 | 43 | 54 | 11.0 | 17 | Sport map | Initial WGDC + boost error |
| 6400 | 350 | 15.1 | 29 | 40 | 11.0 | 18 | Sport map | Initial WGDC + boost error |
| 6600 | 163 | 13.8 | 29 | 40 | 11.1 | 19 | Sport map | Initial WGDC + boost error |
| 6800 | 70 | 1.1 | 30 | 30 | 11.3 | 23 | fuel cut | Initial WGDC + boost error |

### 20.19e, 4th and 5th gear

| rpm | torque request | boost target, psi | duty at target | duty 5 psi short | mixture, AFR | timing | request set by | duty 5 psi short set by |
|---|---|---|---|---|---|---|---|---|
| 2000 | 350 | 6.3 | 75 | 75 | 12.7 | 10 | Torque Limit A | Initial WGDC + boost error |
| 2400 | 350 | 9.3 | 75 | 75 | 12.2 | 11 | Torque Limit A | Initial WGDC + boost error |
| 2800 | 350 | 17.1 | 75 | 80 | 11.6 | 10 | Torque Limit A | cap 80 |
| 3200 | 350 | 18.1 | 69 | 78 | 11.1 | 10 | Torque Limit A | Max WGDC |
| 3600 | 350 | 18.1 | 64 | 73 | 10.9 | 10 | Torque Limit A | Max WGDC |
| 4000 | 350 | 18.1 | 60 | 69 | 10.9 | 11 | Torque Limit A | Max WGDC |
| 4400 | 350 | 18.1 | 55 | 65 | 10.9 | 11 | Torque Limit A | Max WGDC |
| 4800 | 350 | 18.1 | 55 | 65 | 10.9 | 11 | Torque Limit A | Max WGDC |
| 5200 | 350 | 18.1 | 54 | 65 | 11.0 | 12 | Torque Limit A | Max WGDC |
| 5600 | 350 | 18.1 | 54 | 65 | 11.0 | 13 | Torque Limit A | Max WGDC |
| 6000 | 350 | 17.1 | 54 | 65 | 11.0 | 15 | Torque Limit A | Max WGDC |
| 6200 | 350 | 16.1 | 41 | 52 | 11.0 | 17 | Torque Limit A | Initial WGDC + boost error |
| 6400 | 350 | 15.1 | 29 | 40 | 11.0 | 18 | Sport map = Limit A | Initial WGDC + boost error |
| 6600 | 163 | 13.8 | 29 | 40 | 11.1 | 19 | Sport map | Initial WGDC + boost error |
| 6800 | 70 | 1.1 | 30 | 30 | 11.3 | 23 | fuel cut | Initial WGDC + boost error |
