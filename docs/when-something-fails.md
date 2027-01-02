# The car does something odd: what it can be, and what to do after the repair

Start from what is seen or logged. Everything here comes from the items in the last column of each table
(`docs/corrections.md`); most were run in the emulator with 20.19e, not tried on the car.
By sensor instead of by symptom: [sensor-failures.md](sensor-failures.md).

## In a log or on the road

| What is seen | Likely cause | What to look at | Items |
|---|---|---|---|
| Boost stays at spring pressure, duty 0 | a code: pressure sensor, P0068, P0244 to P0246, P2257, tumble valve | read the codes | 300, 694 |
| FBKC exactly −5.0 and about 10° less timing in boost | knock sensor or tumble valve code, not knock | read the codes | 300, 694 |
| Open loop soon after the start of a warm engine, 10 % rich | coolant sensor code | logged coolant 248 or −40 °F: broken wire (the tables then use 158 °F, which is not logged). Coolant normal: P0116 or P0125 | 694, 1726 |
| Logged intake air 248 or −40 °F | broken intake air wire; the tables use 68 °F | read the codes | 1726 |
| Logged airflow 1.1 or 440.6 g/s with the engine pulling | broken airflow sensor wire | read the codes | 646, 1726 |
| Logged pedal never over 15 %, fuel off at higher rpm | a pedal sensor; the log shows the held value, not the foot | read the codes | 467, 1726 |
| The pull ends above 5200 rpm, plate closes to 20 % | speed sensor or network code | `0xFFFF9704`, `0xFFFF971C` | 478 |
| Fuel stops at 4000 rpm on the road | speed signal at 0 | logged MPH | 695 |
| Less pull, no other sign, cams at 0° | any cam code | logged avcs | 708 |
| AFC at +25 % within seconds, rough engine | one dead cylinder | `0xFFFF9FD1` to `0xFFFF9FD4`, misfires of cylinders 1 to 4 | 322, 725 |
| Steady cruise, `0xFFFF9FC9` climbs, no misfires | one weak cylinder | the same bytes | 738 |
| Fuel stops for an instant, then very rich for a second | pressure sensor plug | logged MAP drops out | 469 |
| Lean with more timing for an instant | airflow sensor plug | logged MAF(V) | 469 |
| Lean in a press from one second on | airflow curve, air leak, injector size | AFC + AFL before the press | 720 |
| AFC + AFL about the same + at every airflow, lean at full pedal | split hose between airflow sensor and turbo | hose; load 5 to 10 % low for the pressure | 739 |
| AFC + AFL about the same at every airflow, + or −, cruise AFR right | airflow sensor a few per cent off, or another fuel | load at the same pressure: off = sensor, unchanged = fuel | 1825 |
| AFC + AFL biggest at low airflow, − | battery voltage read too low | logged battery against a meter | 1825 |
| AFC + AFL large at idle, small at cruise | manifold leak | idle against 40 g/s | 739 |
| Trims 0, boost rich and hard to hold | leak between turbo and throttle | load high for the pressure | 739 |
| AFC + AFL + only at idle and low flow, full pedal right | exhaust leak before the front sensor | wideband at idle | 739 |
| Throttle under 2 % at warm idle, airflow normal | air past the throttle, for example a PCV fault | throttle and airflow at warm idle | 744 |
| Less throttle than usual at every small airflow | the same, smaller (since 20 November) | `health_check.py` | 752 |
| Lean only in the first half second | tip-in fuel or a late signal | | 720, 727 |
| Front sensor and wideband differ | front sensor drifts; 2 to 3 % gives 1 to 2 % in boost | steady cruise | 701 |
| All learned values gone at once | weak battery while cranking, or battery taken off | learned fuel, IAM | 244, 726 |

## Looks like a fault and is none

| What is seen | What it is | Items |
|---|---|---|
| 7 to 20° less timing for 0.9 s after a lift with the clutch down | clutch-lift pull | 226 |
| 12 to 30° less for a few rows just after a press | tip-in pull | 224 |
| Timing 0 to 4° in the first minute after a cold start | catalyst heating | 464 |
| Mixture near 12.7 just after a fuel cut | 15 % extra fuel after the cut | 220 |
| Fuel off after a flat-pedal shift | rev limit, then the wait for less boost | 717 |
| Plate open for half a second after a lift in gear | torque request running down | 385 |

## After the repair

| Code | When the engine is normal again | Items |
|---|---|---|
| Sensor wires, knock sensor, P0244 | with the first good test, 0.1 s after the starter turns | 702, 713 |
| P0101, P0068 | after 5 s of load and 5 s of warm idle in one drive | 712 |
| P0245, P0246 | as soon as the driver chip answers "good" | 712 |
| P0116, P0125, P0111 | after a cold start or a drive with stops | 712 |
| **P2257** | **never by itself: clear the codes** | 712, 718 |
| One dead cylinder | clear the learned fuel too, it is about 20 % too high | 725 |
| Any fault that moved AFC + AFL | clear the learned fuel, or two minutes of closed loop at 45 to 50 g/s | 740 |

* **Lamp and stored code** stay longer than the effect: 3 good drives and 40 warm-ups (item 350).
* **Clearing the codes, or taking the battery off,** also wipes learned fuel, IAM and FLKC (items 124, 726).
* **One stored code keeps other tests quiet:** [which-code-hides-which.md](which-code-hides-which.md) (item 1601). Look again after the repair.
* **The tune switches 34 codes off** (item 344). A scan without codes does not prove that those parts are good.
* **Front oxygen sensor stuck (P2195 / P2196)** is not judged while the rear sensor reads about 0.2 to 0.5 V (item 1606).
