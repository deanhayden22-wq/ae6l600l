# What the ROM work means for the tune

One page out of about 470 items (corrections items 106 to 578, 2026-12-31; numbers checked again in item 579). All of it comes from the ROM code; what was also
seen in a log says so. Numbers in brackets are item numbers in `corrections.md`. "The tune" is 20.19c and 20.19e.
20.19f is on the car since 2026-12-31: 20.19e with new MAF, load compensation and open loop cells. The limits and tables behind "Look at these first" are
byte-identical in 20.19e and 20.19f.

What a tenth more or less on each table does, measured: `what-each-table-moves.md` (item 662).
The other way round, which table for which effect: `which-table-for-which-effect.md` (item 669).
How long the car really spends in each cell: `cells-used-in-logs.md` (item 673).
What a new file does on the running program, one command: `python3 scripts/compare_on_engine.py OLD NEW` (item 674).
Which script answers which question: `docs/emulation-tools.md` (item 691).
After a gear change timing is lower than in steady driving, mostly in the first half second; the lag of load adds only 0.2 to 0.5 degrees: items 709 and 711. AFC at +25 % within seconds on a rough engine is a missing cylinder; clear learned fuel after that repair: item 725.
Full load for a minute: the ECU has no timer and no heat estimate, only coolant and intake air act (item 700).
After a fill with another fuel the first full-pedal pulls miss the whole difference. Only closed loop over 40 g/s teaches it: items 505 and 706.
How much timing heat takes out by table, for reading hot logs: item 692.
What each past revision changed there: `docs/what-each-revision-changed.md` (item 685). Run `scripts/check_tune.py` as well: each of the two misses mistakes the other sees (item 684).

20.19g is built and not flashed yet (2027-01-01). What the program says about it: `next-steps-with-the-car.md`, section "What the program says about 20.19g".

## Look at these first

1. **The boost-limit fuel cut cannot act in the tune near sea level above about 2300 rpm.** Its limit (`0x0D2560`) is 25.6 psi of boost for 2.02 s. The code for a high
   pressure sensor, P0108, comes at 22.1 psi for 0.58 s and then blocks the cut. What is left is wastegate duty 0. In stock the cut
   comes first below 22.1 psi. It can act again only with a limit under 36.48 psi absolute (358, 418; whole program run: 459)
   and a shorter wait: 21 psi and byte `0x0CBC0D` at 5 worked in a copy of 20.19e (517). On high ground (13.3 psi outside or less)
   it does work as it is, from about 19 psi of boost, and 20.19e/f can ask for more than that up to 4000 rpm (418).
2. **20.19c asks for boost right at that P0108 limit.** Its highest target is 12 mmHg above it. Peaks in the logs touched it, the longest for
   0.08 s. 20.19e asks for 18.3 psi and is clear of it. The sign on the car would be wastegate duty 0 while boost stands above 22 psi (418).
   With a turbo model in the loop the code comes 0.6 s after boost reaches the target in 3rd; a target 4 % lower avoids it (478).
3. **In 4th gear and up 20.19c asks for 20 psi, not 22.** "Requested Torque Limit A" (`0x0F9788`) is 350 there, so the last boost and duty
   column is never used. Stock has 500. Seen in a log (436).
4. **25 of the 123 edits in the tune do nothing** (counted against stock). List: `tune-edits.md` (436). Counted rev by rev since 20.8 it is 28 of 147 (575). Tables that do nothing at all: `tables-without-effect.md` (417).

## Before you edit

After the edit, before the flash: `python scripts/check_tune.py "rom/NEW.bin"` names the traps below if the file steps into one (547).

| Table or subject | What to know |
|---|---|
| Anything at full pedal | which table is in charge at each rpm and gear: `full-pedal-limits.md` (465) |
| Max Wastegate Duty | cells above 80 act as 80 (`0x014004`) (126). Testing 90 % takes 6 to 40 pulls a side, on 20.19e, logging f32 `0xFFFF620C` (516) |
| Target Boost | Turbo Dynamics acts only from a 12 to 13 psi target (126). A lower target alone gives no less boost, it can give more: lower the duty tables with it (515) |
| Boost near a rev cut | after any rev cut, launch included, fuel waits for boost under 9.67 psi (`0x0CC518`) (435) |
| Rev limit | edit `0x0CC500` / `0x0CC504` and the second stage `0x0CC510` / `0x0CC514` together (108) |
| Base timing | edit Primary and its "Reference (AVCS related)" twin together (127) |
| Fuel at full pedal between drives | it takes the value learned at 40 to 50 g/s cruise, about 1.5 % too lean for it once learned (0.16 AFR); −0.8 % in the December logs. Look at AFL during the pull. Limit 50 as in stock (`0x0CC07C`) keeps it out (538, 542) |
| Several small edits at once | tip-in, pedal line, boost cut, boost target, open loop edge, airflow curve and timing do not disturb each other. Do the airflow curve before timing: it moves the load at which a timing edit begins (540). No other map has to follow it; table to turn old loads into new ones in 548 |
| Less timing in boost | lower "Base Timing Primary Non-Cruise" only. Keep "Knock Correction Advance Max" at 3.8 or more, or IAM stops working there (537). Do not add the hot-air edit of 559 in full on top: together 5.7° less at 4000 rpm and 140 °F (578) |
| Timing under load | "Knock Correction Advance Max" x IAM is added on top of the base map; the "Per Gear" timing tables are multiplied by 0 (128, 297). For less timing in 5th only, `0x0D2D48` at −0.12 works; at 1.0 it ADDS 9 to 13° (524) |
| Cylinder 4 | gets up to 1.05° more timing than the log shows, at 1600 rpm / load 1.0 and 4000 rpm / load 1.8; factory setting (441) |
| FLKC | one cell at −3.8° inside the IAM window clears the whole learned table and restarts IAM (243) |
| "Tau Input A Rising Load Activation" (`0x0CD6E6`; now two "Load Rise Fuel" tables) | no load axis: row 2 is normal driving, row 3 is with both tumble valves shut, row 1 is never used (433) |
| "CL Fueling Target Compensation" | table A (`0x0D14D0`) works, table B (`0x0D1740`) does nothing (345, 356) |
| Tip-in | the B tables are used, never the A tables (121) |
| Requested torque | the Sport map and Limit A are used; keep the three SI-DRIVE maps and both limits equal (120). No zeros beyond the first pedal column (385) |
| Cam maps | a cam that lags its target by 2.6 to 4.6° for long loses its control for 1.5 s without a code (140) |
| MAF | the MAF limit of 475 g/s does nothing; the curve ends at 440.6 (114) |
| Highway mixture | 30 % of steady driving is open loop at 13.8 or richer, switching up to 14 times a minute near load 0.9. The cells are `0x0CFD30` at load 1.0 and under; tried in a copy only (491, 494). 20.19f already moves the edge to load 1.0 at 3000 and 3500 rpm (was 0.93 and 0.85); 2000 and 2500 rpm are as before. Its first log agrees: open loop at 2800 to 3200 rpm and load 0.9 to 1.0 fell from 80 to 3 % (note in 491). Knock steps on the highway come just at this change-over while load rises, so move it in two steps and watch FBKC and FLKC (541) |
| Injectors | 100 % open at load 3.4 at 5500 rpm, 3.05 at 6000, 2.8 at 6500; above that fuel is lost without a code. Logs show no leaning up to 99 % (493). The log shows cylinder 1; cylinders 2 to 4 are 3 to 4 % wider from 5600 rpm up, so 96 % in the log is the end (514). In boost at 80 F air: about 23 psi at 5200 rpm, 19 at 5600, 15.5 at 6000 and 6400, 2 psi less at 50 F (519). That is with the injectors 100 % open; at 90 % it is 19 / 16 / 12 / 12 (562); boost follows a falling target 0.8 to 1.9 psi late, so start the fall 400 rpm early (525) |
| Tables without a definition | 823 tables and 2517 numbers were tried in nine situations: none gives more power that a defined table does not (636, 637, 644 to 659). Six are worth a definition: `tables-worth-a-definition.md` (651). **Never touch the 18 self-test tables of item 644**: P0606 and a fuel cut |
| Declared limits in ECUFlash | too narrow for 40 tables, Rev Limit and Target Boost among them; read a cell again after the edit (450) |

## Injector swap

Six numbers had no definition. Five are in ECUFlash since 2027-01-01, folder "09 Fuel - Injectors and Pump": `0x0CC400`, `0x0CD058`, `0x0CBE08`, `0x0D6028`, `0x0C14D0`. `0x0C7360` is still not shown.
Cranking fuel is six tables of plain time and does not follow "Injector Flow Scaling". `injector-rescale.md` has the full list
(230, 324, 339, 414, 416).
Cold air makes it worse: at 30 °F 20.19e asks for 2 psi more than the injectors feed at 5600 rpm and 4.4 more at 6000; the ECU takes only 1 % off the target there (546).
After the swap the next limit is P0108 at 22.1 psi, at every engine speed. 680 cc gets there up to 5600 rpm (85 % open) and is 97 % open at 6400; 850 cc has room everywhere; 1000 cc is only needed for E85 (535, 543, 562).
For a target near 22 psi three numbers go together: P0108 to 4.7 V, boost cut to 23.5 psi, its wait byte `0x0CBC0D` to 5; P0108 alone leaves no boost cut (544).
680 cc against 1000: idle pulse 1.0 ms against 0.7, and dead time errors cost a third less; 85 % open at 22 psi and 5600 rpm against 58 %. Worksheet ready for both (543).
Run in the whole program with 1000 cc/min, the full worksheet gives today's fuel within 0.04 % everywhere. After the swap 0.1 ms of wrong dead time
is 14 % at idle and 1.3 % at full pedal: trims that are off only at idle mean dead time (518).

## Reading a log

| You see | It is |
|---|---|
| AFR stuck at 11.14 | the end of the sensor table; the mixture may be richer (239) |
| timing 0 to 4° for 20 to 60 s after a cold start, FBKC 0 | the cold-start retard; it ends by air used, not by time (464) |
| AFR exactly 14.70 after a start | a stand-in until the sensor is hot, up to 47 s (248) |
| about 15 % richer for a while after a fuel cut (7 % in 20.19g) | on purpose, while the catalyst recovers (220) |
| fuel swinging ±3 % once a second at cruise | the front sensor test (254) |
| timing drops about 15° for one to three rows just after the pedal goes down, FBKC 0 | an anti-shunt term, not knock (224) |
| timing drops 7 to 20° with the clutch in and rpm rising | the same kind of term, about 0.9 s (226) |
| plate stays open half a second after a lift in gear | torque request running down (385) |
| logged pressure stops at 36.98 psi absolute (about 22.3 psi of boost) | column MAP, SSM id `0x00D`, ends there; id `0x024` already at 18.4 psi of boost. Log f32 `0xFFFF620C` instead (418, 572) |
| FLKC jumps from −3 to 0 | can be the wipe of item 243 |
| FLKC falls by 0.25 or 0.75 | another cell is being read, not a knock. Only a fall of 1.0 can be one (577) |
| full pedal about 1 AFR richer than usual | within 40 s of a start: after-start fuel (564) |
| timing down 1.4° for 2 s after a shift | one false knock (523) |

What to log next, with ready channel groups: `car-log-list.md` (443).

## From the label work (items 800 to 888)

Nothing here asks for an edit. It says where to look, and what not to look at.

* **Late boost at full pedal is the duty limit, not the target.** In 100 of 117 rows more than 2 psi under target, duty sat at "Max Wastegate Duty" (835). Whether more duty would help, the logs cannot say.
* **350 in 4th and 5th is the only torque limit that holds** ("Requested Torque Limit A"); in 1st to 3rd the Sport map itself is the limit (833).
* **At a steady warm pedal only "Idle Airflow Min Target Decel Adder" moves the throttle**, and only when rpm changes (834).
* **A stab from a closed pedal opens about a tenth of a second slower** than one from part throttle. Gear numbers `0x0D63C4` on; little to win (819).
* **Another unit can take power away only with network frame 0x501**: log byte `0xFFFF5FB5` (844).
* **The A/C compressor is off from 5800 rpm** until 5500, so it does not disturb the top of a pull (801).
* **One bad pedal sensor limits the pedal to 15 percent** (802).
* **Read once, parked:** float `0xFFFF3204` must be 0. Anything else takes that many degrees off at every open pedal (842).
* **Free cylinder check in any log:** u16 `0xFFFF9FBE`, `0xFFFF9FC0`, `0xFFFF9FC2`, `0xFFFF9FC4` count misfires of cylinders 1 to 4. One well above the others points to its plug, coil or injector (813).
* **34 trouble codes that stock has on are off in the tune.** They only hide the code; they change no fuel, timing or boost (850).
* **New pages:** by symptom, `which-byte-says-why.md` (885); tables with one value, `flat-tables.md` (886); conditions that can never change, `checks-switched-off.md` (888).

## If something goes wrong on the car

| Sign | First thing to know |
|---|---|
| Fuel or knock learning gone | "clear codes" wipes AFR learning, IAM and FLKC at the next start (124); so does one damaged kept value (244) |
| Wastegate duty 0 | a MAP, wastegate, P2257 or tumble valve code does this (300) |
| Timing 5° lower everywhere | knock sensor code (300) |
| Airflow sensor code, or its plug off | drive gently, no boost: load is worked out from pressure, 10 to 16 % too low in boost on this car (646, 653) |
| Launch limiter does not work | speed signal lost: the ECU then uses 10 km/h until restart or "clear codes" (300, 388) |
| Cruise refuses | check-engine lamp on, whatever the code (393); reason in byte `0xFFFF20DA` (287) |
| A fault but no code on the scan tool | 34 codes are off in the tune and never show (344, 368) |
| Tumble valve delete | all 12 of its codes are on in the tune (348) |

## Flashing

The running ECU refuses a flash request at 14.0 V or more, under 10 V, from 100 rpm, or while rolling (380). A cut-off flash leaves
it reachable as long as the first 4 KB are intact (377). A wrong checksum switches the throttle motor off at key-on (299); all bins here pass.
The flash itself wipes learned values and codes (379). Idle once warm before the first pull: until then the cams are parked (480, [after-a-flash.md](after-a-flash.md)).

## Reading timing in a log

Hot intake air takes 1.05 degrees from 50 to 68 F, then 0.39 degrees per 10 F, and nothing else (481). At 100 F that is 2.3 degrees. Compare pulls at the same intake air temperature.

That is at the same load. In a full pull at the same boost hot air also lowers the load, and from 4000 rpm up timing at 140 F is the same as at 80 F: the ECU does not back off for a hot pull (551).

If a hot pull knocks: "Timing Compensation A (IAT)" steeper from 104 F, with its activation table at about -39 % below load 1.3, acts in boost only (559). It gives light load 0.6 degrees more at 80 F (578).

Cold intake air takes wastegate duty: 7 % less at 41 F, 13 % at 32 F, and the limit falls with it. From 50 F up nothing (511). 65 to 75 % duty in a cold pull is normal.

Cold coolant adds timing at full pedal: 2.1 degrees at 104 F, 3.9 at 68 F, 0 from 122 F (486). In the first 100 s after a cool start 4.9 degrees are missing at part load; that is not knock (486).
Full wastegate duty is allowed from 68 F coolant. From 140 F the program treats the engine as warm.

Hot coolant: 1.3 degrees less timing at 207 F is normal. From 214 F the ECU adds 10 to 20 % fuel, at cruise too, but it never lowers boost and sets no code (487). Watch the gauge: the program does not back off for you.

Low boost: a "Target Boost" of 12.5 psi or less on its own gives MORE boost, 18 to 22 psi, because the correction switches off (530). Down to 13.5 psi is fine. Lower needs the 4 / 5 psi threshold and a lower start duty too, or both duty tables at 0.

Knock: log bytes `0xFFFF81AD` to `0xFFFF81B0`. They count the knocks of cylinder 1, 2, 3, 4 since the ECU started, also above 6100 rpm where FBKC stays 0 (532). Look at which one goes up when FBKC steps down, not at the totals. In old logs count the steps of FBKC and FLKC, not KNOCK_FLAG: the flag shows one knock in four and is mostly noise at light load (533).
