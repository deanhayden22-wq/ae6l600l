---
name: updating-ghidra-labels
description: Use when adding, renaming or retiring AE5L600L Ghidra labels, after a trace or function batch settles names, or when Dean asks "should I update Ghidra", "did you update RetireStaleLabels", "copy the scripts to ghidra_scripts", "rename the wrong labels", says "ghidra is done", or pastes the counts a Ghidra script printed.
---

# Updating Ghidra labels

Ghidra labels are additive. Deleting a call from the import script does not unlabel anything. A stale name survives as a secondary symbol until RetireStaleLabels removes it. Every step below exists because skipping it once left wrong names in Ghidra.

Two sides: Claude edits the repo scripts; Dean runs them in Ghidra. A change is not done until Dean's printed counts match the expected ones.

## Claude's side

1. **Pick the route for each name.**
   - **Settled by a byte-level trace** (function batch, decoded RAM cell): add a record to `disassembly/maps/decoded_labels.json`, then `python scripts/mapping/sync_decoded_labels.py` (report) and `--apply`. It removes every older statement at that address, writes the managed block last so the name is primary, and adds the contradicted names to RetireStaleLabels.
   - **Descriptor labels**: `python scripts/mapping/sync_import_java_labels.py` (report, then `--apply`). Address-keyed; leaves hand-written entries alone.
   - **One-off rename or retirement** (e.g. corrections items 102, 135): edit `disassembly/ghidra/ImportAE5L600L.java` by hand, matching on the **parsed** address, not the text. The same address appears as `0xAD090`, `0x0AD090L` and `0x000AD090`, and text-keyed edits have missed labels four times (item 93). Add the old `(address, name)` pair to `RetireStaleLabels.java` **outside** the generated block, and update its header comment and the `of N` total in its summary `println`.
2. **Never hand-edit between `>>> BEGIN` and `<<< END` markers.** The sync scripts own those blocks and rewrite them.
3. **Keep `run()` small.** The JVM caps a method at 64 KB ("code too large"). Decoded labels live in `decodedLabelsN()` helpers of 300 statements; put any large hand addition in a helper too.
4. **Stamp and check.**
   - `python scripts/mapping/label_provenance.py --apply`
   - `python scripts/check_label_sync.py --item <N>` (report: addresses the item names that Ghidra will never see)
   - `.\scripts\check.ps1` (Windows) or `scripts/check.sh` (Linux)
5. **Record it** in `docs/corrections.md`. Take the next item number from main's copy, not a branch's: branch items were renumbered at the 2026-12-11 merge.
6. **Work out the counts Dean should see**, from the repo files:
   - Import: `grep -cE 'count \+= label(Comment)?\(' disassembly/ghidra/ImportAE5L600L.java`. Every call returns 1 on success, so "Applied" should equal this, less any WARN lines.
   - Retire: the total is `grep -c 'n += drop(' disassembly/ghidra/RetireStaleLabels.java`, printed as "removed N of <total>". N is only the names still present, so it is 0 on a re-run. The **total** proves which version ran.
   - Run the same two counts on `~/ghidra_scripts/` copies. If they match the repo, the new class is not distinguishable by count; say so.
7. **Compare with Ghidra's copies before overwriting them.** Strip CRs, then diff the repo files against `~/ghidra_scripts/ImportAE5L600L.java` and `RetireStaleLabels.java`. A difference is not proof the shadow is wrong: it was right about `FFFF65FC` and `FFFF63F8` once (CLAUDE.md rule 5). Settle every difference that is not this change before copying.
8. **Copy only when Dean asks.** Copy both files, then set each copy's modified time to now: PowerShell's `cp` keeps the old time, and Ghidra then runs its cached compiled class with no warning. Cache: `AppData\Roaming\ghidra\ghidra_12.0.2_PUBLIC\osgi\compiled-bundles\`.

## Dean's side (hand this over as a short checklist)

1. Script Manager > **Refresh**.
2. Open `AE5L600L 20g rev 20.19d 2.bin` in the project `AE5l600l rev 20.2`. It is the only program there since 2026-12-22; the old ones are in `~/ghidra_backups`.
3. Run **RetireStaleLabels first**, then **ImportAE5L600L**.
4. Paste back both summary lines: "removed N of T" and "Applied C". "Finished!" proves nothing.

## Reading the counts back

| Printed | Means |
|---|---|
| T matches the repo's drop count; C matches the import count | New scripts ran. Done. |
| T or C matches the **old** copy's count | Ghidra ran the cached class. Re-copy, set the modified time, Refresh, run again. |
| WARN lines | That label failed; read the address and name. |
| Import ran before Retire | Harmless if Retire is then run; but an old Import re-adds every retired name. |

## Answer shape

What changed (address: old name -> new name, with the corrections item), which files were edited, the expected counts, and the checklist for Dean. Commit only on Dean's word.
