# Which script answers which question

About 760 scripts lie in `scripts/`. This page names the ones to start from. All of them only read `rom/` and the logs. To search the rest:

```
python3 scripts/trace/find_tool.py boost spool       (all words must be in the description)
python3 scripts/trace/find_tool.py --used            (the modules the others build on)
```

## Questions about a tune file

| Question | Command |
|---|---|
| Does this new file step into a known trap? | `python3 scripts/check_tune.py "rom/NEW.bin"` |
| What does the new file change on the running engine? | `python3 scripts/compare_on_engine.py OLD NEW` |
| Are the checksums right? | `python3 scripts/rom_checksum.py FILE` |
| What does one table move, and how much? | `docs/what-each-table-moves.md`; the other way round: `docs/which-table-for-which-effect.md` |
| Does the car ever use this cell? | `docs/cells-used-in-logs.md` |
| Does this table do anything at all? | `docs/tables-without-effect.md` |
| How small a change can this table store? | `python3 scripts/trace/smallest_step.py` |

## Questions about a log

| Question | Command |
|---|---|
| Why does a logged value not match its table? | `docs/channel-index.md`, then `scripts/analysis/explain_channel.py` |
| What would the program have done with this log? | `scripts/trace/log_replay.py` (whole program, row by row) |
| How did a drive do, in numbers? | `scripts/score_log.py` |
| Is the engine as it was: leaks, sensors, idle? | `python3 scripts/trace/health_check.py "logs/<day>"` (`docs/health-check.md`) |
| How old can a logged value be? | `python3 scripts/trace/channel_age.py` |

## Building a new experiment

| Need | Use |
|---|---|
| The whole program with a driver, sensors and a throttle plate | `scripts/trace/whole_car.py`, class `Car` |
| The same with knock put in | `emu_knock_whole_program.py`, class `Knock` |
| The same at idle, rpm by itself | `emu_idle_whole_program.py`, class `Idle` |
| A start with the starter turning | `emu_real_start.py`, class `Start` |
| A turbo that answers the duty | `emu_boost_loop_whole_program.py` |
| Change something in a copy and compare | `change_and_compare.py` (`compare`, `trial`) |
| One routine alone | `scripts/sh2e_emu.py` |

## Traps that cost a wrong answer before

* **Warm up 45 s before judging fuel.** After-start fuel fades for about 40 s (items 477, 679). 12 s gives up to 16 % too much fuel.
* **Compare from the same moment.** Two runs that start apart differ by themselves. `change_and_compare.py` copies the running program.
* **Keep the network alive above 5000 rpm.** With no frames from the other units the ECU limits the pedal. Use `HEALTHY_NET`.
* **A start needs the cranking flag `0xFFFF726C` = 1** while the starter turns, or the after-start fuel is never loaded (item 661).
* **A tenth of the largest value is not a tenth of each cell.** Small cells of the same table move much more (item 662).
* **"Moved nothing" means not in this situation.** 34 of 93 silent tables act in a rare state (item 675).
* **Raise both base timing maps.** The ECU takes the smaller of "Primary" and "Reference" (item 127).
* **Put the stored sums of the ROM regions right** when a table is changed in memory (`poke` in `emu_undefined_tables_lever.py`). The program sums some regions while it runs and stops the fuel after 32 bad answers (item 299).
