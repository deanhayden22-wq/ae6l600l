# Skill audit (2026-12-15)

Which Claude Code skills would help in this repo, and how the existing ones are doing.
Report only: no skill, setting or plugin was created or changed.
(Replaces the earlier `skill-usage-audit-2026-12-15.md`, which covered only the chat half.)

## Evidence used

| Source | What it gave |
|---|---|
| `git log --since="6 months ago"` | 108 commits, 2026-07-12 to 2026-12-11, grouped by hand below |
| `CLAUDE.md`, `docs/analysis-plan.md`, `docs/workflow.md`, the five project skills, project memory | Written procedures and the warnings that cost something |
| 22 Claude Code transcripts whose working folder is this repo (this PC) | Skill loads, and Dean's own wording |

**Weakest link:** the chats on this PC don't cover most of the recent work. No transcript here is dated
2026-11-02 to 2026-12-11, yet 19 commits landed then (function batches 1-6, pipeline, valet limiter,
20.19e). That work probably ran on the Linux analysis box (`b619e38`: "combine_logs pushes to the
analysis box"). That's inferred, not checked. Run the audit there too before judging the skills.

## What the work actually is (6 months, hand-grouped from commit subjects; approximate)

| Kind of work | Commits | Covered by |
|---|---|---|
| ROM tracing, open-holes, corrections, verification tooling | ~54 | tracing-rom-code |
| Logs, tune progress, new revs, tune state | ~24 | reviewing-a-new-log, reporting-tune-progress, diffing-rom-revs, proposing-table-changes |
| **Ghidra label changes and re-imports** | **11** | partly: step 5 of tracing-rom-code; memory `reference_ghidra_script_reimport.md` |
| Function-programme batches and census | 7 | `docs/analysis-plan.md` Part 1; batches run as workflows |
| **Patch building and flash-safety gates** | **4** | CLAUDE.md tools table only |
| Definition XML sync and fixes | 4 | CLAUDE.md "Do NOT edit the definition XMLs" |
| Live view and SSM writes | 4 | `scripts/liveview/README.md` |

Ghidra labels: `1513b35 8d7e02f aa77ded 7807f09 67e0ca7 7c04641 a004a56 2608488 27f0dca dcb0aea 2cea3a1`.
Patches: `b752493 fae91ea c312a85 06c4a3f`. Definitions: `1962574 2c1d36c f5d2be6 820291a`.

## Existing skills against the chats

| Skill | Since created (2026-10-11) | Verdict |
|---|---|---|
| tracing-rom-code | Loaded both times it applied (10-12 "trace the tau function at 0x030D32"; 12-12 "check the ROM") | Working |
| reviewing-a-new-log, diffing-rom-revs, proposing-table-changes, reporting-tune-progress | No such chat on this PC since they were written; the log/rev work of 11-22 to 11-28 (`f0a4b69`, `b619e38`) has no transcript here | Untested here |
| handing-off-between-chats (user-level) | 10-12 "start Task 2 from the handoff": Claude read `HANDOFF_2026-10-11.md` directly and skipped the pick-up steps | Missed: the description has no pick-up phrases |

## Candidates

### 1. updating-ghidra-labels: **worth a skill** (observed)

- **Recurs:** 11 commits across 2026-08-17 to 12-11, the most frequent kind of work no skill fully covers.
- **Dean's own words:** "should i update the ghidra again?" (08-19), "did you update retirestalelabels?"
  (08-19), "rename the two wrong Ghidra labels" and "copy the scripts to ghidra_scripts" (12-12),
  "ghidra is done, what's next for htat?" (10-12).
- **Procedure is spread over four places:** CLAUDE.md (additive labels, RetireStaleLabels first, match
  on parsed address, ~/ghidra_scripts shadow), tracing-rom-code step 5 (names `sync_import_java_labels.py`
  only, not `sync_decoded_labels.py`), memory (copy, touch, Refresh, check the printed counts; four
  programs), and `label_provenance.py` afterwards.
- **Cost when missed:** stale names survive in Ghidra; the shadow copy was overwritten wrongly once
  (CLAUDE.md rule 5); the compiled-class trap.
- **Draft description:** Use when renaming, retiring or adding Ghidra labels, or when Dean asks "should I
  update Ghidra", "did you update RetireStaleLabels", "copy the scripts to ghidra_scripts", or reports
  re-import counts.
- Split the steps into what Claude does (sync scripts, provenance, retire list, check) and what Dean
  runs in Ghidra (copy, touch, Refresh, retire then import, read the counts back).

### 2. building-a-rom-patch: **worth a skill, once a second patch starts** (inferred)

- **Recurs, and more is coming:** pipeline Phase 0 / 0b and the valet-limiter draft (`b752493 fae91ea
  06c4a3f`). Dean asked for exactly this on 07-26: "if we wrote our own custom patch for this rom IE
  valet mode or ghost cam on/off or antilag etc. how can we test and make sure". Memory also holds the
  map-switch patch idea.
- **Stakes:** this code is flashed to the car. The gate order (`patchbuild/<patch>.py --gates`,
  `rom_allocation.py --check-claims`, `patch_lint.py`, `rom_checksum.py`, `patch_emulate.py`,
  `sh2e_asm.py` round-trip) is written only as a tools table in CLAUDE.md.
- **Weakest link:** only one new patch (valet limiter) is in progress, so it isn't recurring yet.
- **Draft description:** Use when designing, building or checking a code patch for the AE5L600L ROM
  (valet limiter, ghost cam, antilag, map switch, launch or SSM patches), or when Dean asks "is it safe
  to flash" or "how do we test this patch".

### 3. Corrections item numbering: **better as a CLAUDE.md line** (observed)

- `ff95ebd`: "today's items renumbered 134-135". Branch work and main both took the same item numbers and
  had to be renumbered at merge; memory says new items continue from 136.
- Suggested line: "Before adding a `docs/corrections.md` item, take the next number from main's copy,
  not the branch's; work on a branch renumbers at merge."

### 4. Shrink CLAUDE.md by moving procedures into skills: **worth doing** (observed size, inferred saving)

- CLAUDE.md is 44,802 bytes, roughly 11,000 tokens, and loads on every turn of every chat here.
- The definition-sync procedure, the Ghidra re-import trap and the patch tools are procedures for
  occasional tasks. Skills load only when their task comes up.
- Evidence that a skill would actually load: tracing-rom-code fired both times it was needed.
- **Weakest link:** if a skill doesn't fire, its rule is gone from that chat entirely. Keep the
  one-line "never" rules in CLAUDE.md and move only the step-by-step parts.

### Not worth a skill

- **Definition XML edits:** 4 commits, none since 2026-08-19; CLAUDE.md already has the full procedure.
  The one pending rename (open-holes #14) waits on Dean. Fold it into candidate 4 if CLAUDE.md is slimmed.
- **Live view:** one day of work (12-11), not yet tested on the car. Revisit after the car test.
- **Function-programme batches:** the procedure lives in `docs/analysis-plan.md` Part 1 and runs as a
  workflow. tracing-rom-code already says to read it first.

## Suggested follow-ups (not done)

1. Write updating-ghidra-labels (candidate 1).
2. Add the item-numbering line to CLAUDE.md (candidate 3).
3. Add pick-up phrases to the hand-off skill (`~/.claude/skills/handing-off-between-chats/SKILL.md`).
4. Run this audit on the Linux analysis box to score the four untested skills.
5. Decide on slimming CLAUDE.md (candidate 4) before writing building-a-rom-patch, since it would take
   the patch tools section with it.
