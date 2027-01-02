# Limits of the code that the car comes close to

From 61 logs of 20.19c, 20.19e and 20.19f, 19 hours with the engine running (item 1602). Full list: `disassembly/analysis/limits_near_driving_trace.txt`;
made by `scripts/trace/limits_near_driving.py`. "Times" is how often the reading went over the number, not how often the action followed: most have more conditions.
The numbers are the same in 20.19c, e, f and g.

**Full pedal**

| Limit | Number | What happens there | In the logs |
|---|---|---|---|
| Load 3.5 | `0x0D2F84` / `0x0D2F88` (3.45 / 3.5) | over it FLKC learns nothing; FBKC still works | highest 3.48: **the next step in boost goes past it** |
| 6000 / 6100 rpm | `0x0D2DB4` / `0x0D2DB8` | from 6100 no new FBKC or FLKC (item 473) | 6 times |
| 6680 rpm | `0x0CC504` | fuel comes back after the rev limit | highest 6626, 54 under |
| 6700 rpm | `0x0C4FBC` | misfire monitor stops | 74 under |
| 36.48 psi absolute | `0x0D8A88`, P0108 | wastegate duty 0 after 0.58 s (items 358, 900) | 4 rows on 8 August with 20.19c, none since |
| Pedal 75 %, back at 65 | `0x0C025C` / `0x0C0258` | air conditioning off for up to 18 s (item 236) | 113 times |
| 5800 rpm, back at 5500 | `0x0C0250` / `0x0C0254` | air conditioning off | 8 times |

**Heat**

| Limit | Number | What happens there | In the logs |
|---|---|---|---|
| Intake air 70 °C | `0x0CC020` | fuel learning (AFL) stops | once, highest 74 |
| Coolant 95 °C | `0x0CC028` | fuel learning stops | 24 times, highest 99 |
| Coolant 100 °C | `0x0D9FAC` | the cams do not learn their rest position | never, 1 under |

**Cold**

| Limit | Number | What happens there | In the logs |
|---|---|---|---|
| Coolant 0 °C, back at 5 | `0x0D9E78` / `0x0D9E7C` | the cams stay parked | one start, at -3 |

**Idle and stopping**

| Limit | Number | What happens there | In the logs |
|---|---|---|---|
| 725 rpm | `0x0C0234` | the compressor is not switched on under it; one that runs stays on | 296 dips |
| 600, 550, 500 rpm | about 25 numbers | self-tests and idle functions stop counting | 100, 77 and 62 dips |
