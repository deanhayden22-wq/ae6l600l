# After a flash: what is learned again, and when

Items 379, 480 and the items named below. A flash (and "clear codes" at the next start) empties the learned values. In 20.19c and 20.19e:

| What | Starts at | Comes back | Until then |
|---|---|---|---|
| Knock multiplier (IAM) | 1.0 (stock 0.5) | at once | full knock advance from the first start |
| Fine knock table (FLKC) | 0 | with knock in the learning window (473) | nothing taken off |
| Cam zero | 30 degrees, "not learned" | 10 s above 50 C coolant, then about 2 s of idle under 1100 rpm at a standstill (50 to 100 C) | **both intake cams stay parked for the whole drive** |
| Fuel trim, AFL | 0 in all four cells | each cell only while you drive in it in closed loop: about 20 to 30 s for 5 % (474) | that airflow runs without its trim |
| Idle air | 0 | at a warm standstill, in steps of 2 s (212) | idle feedback does the work |
| Lowest idle air | default | at key-off after 202 s of warm steady idle (235) | |
| Throttle closed position | default 10.384 | first key-off, engine under 300 rpm (246) | default |

## Seen in the logs

* **Cam reading while cold.** Of 20 cold starts, two read 3 to 4 degrees while cold: the first start after 20.19c (7-29) and after 20.19e (11-24). All
  others read 0. Both drop to 0 as rpm first falls under 1100, at 62 C. So `avcs` above 0 on a cold idle means: the learned values were wiped.
* **Fuel trim above 40 g/s**, the cell that full pedal uses, came back late: after 20.19e it was still 0 after 107 minutes and 54 km (last log of
  11-28), after 20.19c it moved within 25 minutes and was back at 0 later. Full pedal is open loop and does not teach it.

* **How long in all (item 985, 13 wiped starts):** about 10 minutes of driving up to 40 g/s. Judge the mixture of pulls after that; knock and AFC + AFL from the first minute.

## For the first drive

1. Let it idle warm once, under 1100 rpm, before the first pull. Normally the warm-up does this by itself. Driving off cold without one stop leaves the cams parked.
2. When you judge full-pedal fuel against an older drive, look at AFL above 40 g/s in both. A few percent there is a trim, not the map.
3. **After a fill with another fuel** (more or less alcohol) ordinary cruise does not prepare full pedal: it teaches the cells under 40 g/s only. Full pedal gets the change after
   about a minute of calm closed loop over 40 g/s, which is roughly 75 to 80 mph in 5th. Check that AFL above 40 g/s has moved before the first pull (item 1115).
