# docs/

Active-tune reasoning and reference material that doesn't fit into the
disassembly proper. Captured from working notes on **2026-05-04**.

These are point-in-time snapshots, not live state. ROM bins are
overwritten in place (same filename, new content), so any address,
table value, or rev-specific finding here may be stale by the time
you read it. Re-verify against the current ROM and `definitions/` XML
before making a decision.

## Contents

**Tune state**

- [findings-for-the-tune.md](findings-for-the-tune.md) — **one page: what the ROM work means for the tune.**
  What to look at first, what to know before an edit, how to read odd log values.
- [full-pedal-limits.md](full-pedal-limits.md) — at full pedal, by rpm and gear: which table is in charge (item 465)
- [`self-tests-in-a-log.md`](self-tests-in-a-log.md): which ECU self tests change the fuel while driving, and how they look in a log
- [`sensor-failures.md`](sensor-failures.md): one sensor fails: the code, how fast, and what the engine does (item 467)
- [when-something-fails.md](when-something-fails.md): from what is seen to the likely cause, and what to do after the repair (item 733)
- [which-code-hides-which.md](which-code-hides-which.md): a stored code keeps other tests quiet: which ones (item 1601)
- [health-check.md](health-check.md): one log against the normal values of this car (item 749)
- [which-table-for-which-effect.md](which-table-for-which-effect.md): what to edit for a wanted change, strongest first
- [what-each-table-moves.md](what-each-table-moves.md): every table raised and lowered, and what moved (item 685 has the same by revision:
  [what-each-revision-changed.md](what-each-revision-changed.md))
- [cells-used-in-logs.md](cells-used-in-logs.md): the cells of the main maps the car really drives in, in seconds
- [emulation-tools.md](emulation-tools.md): which script answers which question
- [constants/self-tests.md](constants/self-tests.md): single numbers of the self tests
- [replay-a-log.md](replay-a-log.md) — run a car log through any ROM in the emulator (items 461-464)
- [tune-state.md](tune-state.md) — what each 20.x rev changed, what's
  baselined where, the 4-25 baseline log, what's been verified vs
  pending.
- [open-issues.md](open-issues.md) — the active issues list. Symptoms,
  data location, what's been tried, what's next. Updated per rev.

**Workflow**

- [analysis-plan.md](analysis-plan.md) — the ROM-analysis game plan.
  Where coverage actually stands, the measured hit rate from the first two
  triage slices, the triage-before-decode sequence, and the standing rules.
  **Read before starting a new line of analysis.**
- [open-holes.md](open-holes.md) — the live worklist.
- [channel-index.md](channel-index.md) — every logged channel: what makes it,
  its trace, how well it rebuilds, what is missing. **Start here when a logged
  value does not match its table.**
- `scripts/check_car.py "logs/<folder>"` — is the car in order? Nine parts checked from a new log against 2026 (item 963)
- `scripts/check_lines.py` — do several branches fit together before a merge? (item 971)
- `scripts/check_tune.py NEW.bin` — looks a new tune file over for the traps in findings-for-the-tune.md (item 547)
- [next-steps-with-the-car.md](next-steps-with-the-car.md) — what to build, log and drive next, in order, and what each result decides (item 595)
- `scripts/score_log.py "logs/<day>"` — knock of new logs against before: minutes, incidents, verdict per zone (item 592)
- [first-drives-20.19g.md](first-drives-20.19g.md) — one page for the first drives with 20.19g: which file, what to drive, what to read, and the old value of every changed cell, edit by edit
- `scripts/check_19g.py "logs/<folder>"` — does each edit of 20.19g show in a log, and how often does it knock there (item 980)
- `scripts/knock_or_noise.py "logs/<folder>"` — is the knock in the first second after a pedal press real (item 1209)
- `scripts/which_cylinder.py "logs/<folder>"` — which cylinder knocks, from the new knock counters (item 1221)
- `scripts/loud_cylinder.py "logs/<folder>"` — is one cylinder loud all the time under load, which the knock counters cannot show (item 1790)
- [car-log-list.md](car-log-list.md) — every open question that only a log can settle, with the channels for it
- [staged-20.19f.md](staged-20.19f.md) — the December plan (timing and cam) tried in a copy; the cam half is in 20.19g
- [tune-edits.md](tune-edits.md) — does each edit in the tune reach the engine?
- [first-drives-after-injectors.md](first-drives-after-injectors.md) — one page for the first drives after new injectors: what to do in which order, and what each mistake looks like
- [after-a-flash.md](after-a-flash.md) — what the ECU learns again after a flash, when, and what is off until then
- [which-byte-says-why.md](which-byte-says-why.md) — by symptom: the address in the ECU that keeps the reason (item 885)
- [flat-tables.md](flat-tables.md) — lookup tables that hold one value in every cell, and the cell each would move (item 886)
- [checks-switched-off.md](checks-switched-off.md) — conditions that can only ever have one answer, all stock (item 888)
- [limits-near-driving.md](limits-near-driving.md) — fixed limits of the code the car comes close to, by situation (item 1602)
- [edit-side-effects.md](edit-side-effects.md) — which outputs move when one table is edited
- [workflow.md](workflow.md) — the drive→log→ingest→diff→propose→flash
  iteration loop. Read this before running any analysis script.

**Subsystem notes**

- [pedal-throttle.md](pedal-throttle.md) — three-table pedal-to-throttle
  architecture (RQTQ APP × Base × Target Throttle), the ratio=1.0 WOT
  cliff, current pedal map design state.
- [turbo-character.md](turbo-character.md) — 20G spool data, boost
  attainment, response-lag findings. The reason most low-RPM under-
  response complaints are not pedal-map fixable.
- [boost-control.md](boost-control.md) — how target, duty and limit are made, every table with its value, what switches the duty off
- [avcs.md](avcs.md) — AVCS findings: stock-comparator caveat, AVCS-MAF
  coupling result, available analysis tools.
- [knock.md](knock.md) — knock detection pipeline, FLKC sign convention,
  ghost-zone analysis, boost-control coupling.
- [transient-fuel.md](transient-fuel.md) — accel enrichment + tau-alpha
  wall-film dynamics. Levers for the AVCS-ramp-lag knock open issue.
- [ol-fueling.md](ol-fueling.md) — five OL fueling tables, the
  "identity-of-three" rule, where it lives in the def XML.

**Reference**

- [tables-without-effect.md](tables-without-effect.md) — tables in ECUFlash that do nothing in the current tune
- [definition-names-checked.md](definition-names-checked.md) — the names in ECUFlash compared with the code
- [editor-limits.md](editor-limits.md) — tables whose declared limits are too narrow
- [undefined-tables.md](undefined-tables.md) and [tables-worth-a-definition.md](tables-worth-a-definition.md) — tables no definition names: what they do, and which deserve one
- [constants/](constants/) — single numbers no definition names, by subject: [fuel](constants/fuel.md), [open loop and cuts](constants/open-loop-and-cuts.md),
  [timing and knock](constants/timing-and-knock.md), [throttle, idle, torque](constants/throttle-idle-torque.md), [boost, cams, pump](constants/boost-cams-pump.md), [sensors and network](constants/sensors-and-network.md)
- [architecture.md](architecture.md) — the chip, its instruction set and the right Ghidra language
- [corrections.md](corrections.md) — every settled error and finding, numbered; [verification-status.md](verification-status.md) — how far each table and address is checked
- [pipeline-plan.md](pipeline-plan.md) — the verify pipeline; [plans/valet-limiter.md](plans/valet-limiter.md) — a patch plan (a draft with placeholders, not flashable), with its claims in [plans/valet-limiter.claims.md](plans/valet-limiter.claims.md)
- [scope-cliffs-flagged.md](scope-cliffs-flagged.md) — an open plan from May for filling in `cliffs_flagged.csv`; not built
- [ssm-ids.md](ssm-ids.md) — the standard logger ids of this ROM
- [cruise-tables.md](cruise-tables.md) — when the Cruise maps are used (and why it makes no difference in 20.19e), the pairs, addresses of the cruise tables
- [ssm-read-patch.md](ssm-read-patch.md) — the 178-byte SSM
  read-addresses patch that makes extended logging possible.
- [ssm-writable-settings.md](ssm-writable-settings.md) — the 32 settings
  a scan tool can write. Over CAN only "reset ECU" (0x60) is accepted. Over
  K-line all 32 are, including idle adjust, timing retard and the dealer
  test mode.
- [drive-routes.md](drive-routes.md) — which logs are the same road, and the
  20.19c/e/f numbers on it. Read before comparing two revisions.
- [logs.md](logs.md) — log file inventory, schema notes, logger column
  meanings (FFB vs AFR vs wbo2, EGT in ohms, CL/OL state codes, AFC
  sign convention — all the non-obvious things).

**Methodology**

- [methodology/cruise-residency.md](methodology/cruise-residency.md) —
  cruise filter definition, per-table cliff thresholds, deliverable
  shape for cruise-on-grid analysis.
- [methodology/pedal-correction.md](methodology/pedal-correction.md) —
  detecting hunting from APP direction reversals; pairing with
  response-lag check to separate pedal-map issues from turbo-lag.
- [methodology/stock-comparator.md](methodology/stock-comparator.md) —
  why stock-vs-tune AVCS comparison breaks at the boost-transition
  load band, and how to segment recommendations.
- [methodology/no-inference.md](methodology/no-inference.md) — rigor
  rule: don't reverse-engineer values from saturated/lossy data; defend
  claims with numbers; ask before assuming.

## See also

- [../README.md](../README.md) — top-level repo orientation, directory
  map, source-of-truth rules.
- [../CONTRIBUTING.md](../CONTRIBUTING.md) — commit-message convention,
  doc-update conventions, script path conventions.
- `scripts/analysis/log_review_checklist.md` — the per-log review SOP
  (eight steps with locked filter constants).
- `logs/REVIEW_LOG.md` — append-only per-log review history.
- `scripts/analysis/trends/` — append-only per-metric CSVs.
