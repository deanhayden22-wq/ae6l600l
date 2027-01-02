# Is the engine as it was? One log against all earlier ones

```
python3 scripts/trace/health_check.py "logs/<day>"
```

It prints `ok` or `LOOK` for fourteen values. Twenty minutes with the usual channels are enough: warm engine, some idling in neutral, some steady cruise. Made with items 749, 757 and 1604.

| Value | Middle | Lowest and highest day | If it is outside |
|---|---|---|---|
| AFC + AFL at 2 to 5 g/s | +2.3 % | −2.3 to +3.1 | manifold or exhaust leak if high (item 739) |
| AFC + AFL at 8 to 13 g/s | +0.8 % | −3.1 to +4.7 | |
| AFC + AFL at 24 to 33 g/s | −1.6 % | −3.1 to 0.0 | all four moved together: airflow curve, fuel, or a split hose before the turbo |
| AFC + AFL at 38 to 55 g/s | −1.6 % | −3.1 to +0.8 | the value full pedal uses |
| Warm idle, rpm | 803 | 803 to 808 | |
| Warm idle, airflow | 3.8 g/s | 3.6 to 5.2 | high with A/C on |
| **Warm idle, throttle** | 4.1 % | 2.0 to 5.5 | **near 0: the engine gets air past the throttle, as in June before the PCV repair (item 744)**; well over 5.5: too little air gets by, a dirty plate or a blocked path, and warm starts dip long before P0506 comes (item 1703) |
| **Air past the throttle** | 0.0 g/s | −0.1 to +0.4 (20 drives of May and of 21 June to August) | PCV, catch can hoses, any hose to the manifold; **1.2 to 1.8 in all drives since 20 November (item 752)** |
| **The same from coasting** (pedal closed, in gear) | −0.2 g/s | −0.5 to +0.1 (19 drives of the same months) | as above; **1.4 to 1.6 since 20 November (item 1604)**. If both say LOOK it is real: a hose, or the plate itself |
| Wideband minus front sensor | +0.06 AFR | 0.0 to +0.1 | one of the two sensors drifts (item 755) |
| Warm idle, timing | 12.2° | 12.0 to 13.0 | |
| Wideband in closed loop, 24 to 33 g/s | 14.5 | 14.3 to 14.6 | one of the two lambda sensors has drifted |
| Load at the same pressure, under 10 psi absolute | 0 % | −0.9 to +1.3 | cam, airflow sensor or a leak |
| Load at the same pressure, 10 to 16 psi absolute | 0 % | −0.9 to +2.0 | the same |

* **Normal** is the range of day values of 12 drive days with 20.19c, 20.19e and 20.19f. The script allows a little more on both sides.
* **Load** is corrected for intake air temperature with the exponent seen in the logs (item 745).
* **After a change of the airflow curve, the injector numbers or the cam maps** the normal values no longer hold. Rebuild with `health_check.py --make` after a few drives and change this table.
* **Several logs at once:** `health_check.py --logs` prints the two values of air past the throttle for every log.
* **It does not see** one weak cylinder (items 736, 742) or a leak between turbo and throttle at cruise (item 739).
* **After a repair of the air path:** clear codes once, 4 minutes of warm idle, one key-off (item 1702). Not before the repair: that makes warm starts worse (item 1707).
* **Cams:** with the pedal held still, avcs should never fall to 0 and come back. If it does, the other cam hangs (item 1723, `scripts/trace/cam_drops_in_logs.py`).
* **Warm starts dip from one day to the next, cold starts are fine:** air got blocked at once, not slow dirt (item 1707).
