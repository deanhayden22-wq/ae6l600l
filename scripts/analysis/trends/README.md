# Trends store

Per-metric CSVs that accumulate across log reviews. Append-only; never
overwrite. Every row carries `log_date` and `rom_rev` so any cell's
history can be traced log-over-log and across tune iterations.

Schemas and filter definitions live in
`scripts/analysis/log_review_checklist.md`. Do not change column order
without also updating that file.

| File | One row per | Step in SOP |
|--|--|--|
| `knock_by_cell.csv` | (log, rom_rev, rpm_bin, load_bin) | 1.4 |
| `wot_pulls.csv` | (log, rom_rev, pull) | 2.2 |
| `pull_ramps.csv` | (log, rom_rev, pull) | 2.6 |
| `maf_corr_by_mafcell.csv` | (log, rom_rev, mafv_bin, mafgs_bin) | 3.3 |
| `stutter_events.csv` | (log, rom_rev, event) | 5.6 |
| `ve_proxy.csv` | (log, rom_rev, rpm_bin, mrp_bin) | 6.1 |

`knock_by_cell.csv` picks `load_bin` with the ECU's load since 2026-12-28; `load_used` says so
(`ecu_calc` / `ecu_logged` / `log`). Blank = an older row, picked with the log's `load` column:
do not compare cells across the two. To convert the logs on a machine without touching any other
trend file: `log_review_ingest.py --map logs/rom_rev_map.csv --all --knock-only` (done 2026-12-28 for the 48 mapped logs on
dean-myms360; the laptop-only logs are still blank). `log` = no bin in `rom/` for that rev (20.7).

Ghost-knock criterion: a (rpm_bin, load_bin) cell with `event_count_fbkc>0`
across 3+ distinct rom_rev values in `knock_by_cell.csv` = ghost zone.
