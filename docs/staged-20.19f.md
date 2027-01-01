# The staged 20.19f, tried in a copy

The edit list is the owner's (2026-12-11, `docs/tune-state.md`, "20.19e -> 20.19f"). Not built, not flashed. Everything here comes from a copy in memory
(`scripts/trace/emu_staged_19f.py`) run in the whole program.

## Build it from the right file

**Two of the four edits are already in the 20.19e file of 29 November** (md5 `8218227088515ae8565b136be6377e73`): the wastegate cell at 6400 rpm and the rpm axis of
"Knock Correction Advance Max Non-Cruise". The file of 22 November (md5 `a249be081121f49f20ae0b32f079f114`) has neither. Start from the newer one; then only base timing and cam are left.

## What each edit does (item 394 of the plan, corrections item 580)

| Edit | In the program |
|---|---|
| Base timing, 8 cells in 4 maps | 0.70° less at 3300 to 3500 rpm from load 0.94 to 1.2, 0.47° at 3100, 0.23° at 3900, 0.18° at 2800; also 0.48° at load 0.8. Nothing at load 1.8 or outside 2600 to 4000 rpm |
| Cam back to 20.19c, 1600 to 2200 rpm | up to 3.7° less at 2000 rpm and load 1.12. It reaches to 2500 rpm (2.5° less at 2300) and from load 0.9 |
| Wastegate cell 6400 rpm, torque 0 | acts only at a nearly closed pedal at 6400 rpm: 45 % duty becomes 30. Nothing at full pedal |
| Knock advance axis | no difference below load 3.53 (item 575) |

Mixture, load, injector time, boost target, throttle, exhaust cam and codes: the same.

**The slope stays.** Timing at 3300 rpm falls by 0.3° from load 0.94 to 1.2 before and after: the edit moves the whole line down and does not make it fall with load.
