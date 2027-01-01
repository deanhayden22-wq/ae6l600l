# Numbers no definition names: Sensors and network

810 single numbers read by the code at `0x011000`..`0x02DFFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
**What stands out**

* **The tune changed none of these numbers.** 20.19c carries the stock value in every row.
* **Air conditioning** is blocked from 112 °C coolant until under 111 (`0x0C0248`, `0x0C024C`), and from 5800 rpm until under 5500 (`0x0C0250`, `0x0C0254`).
* **Load from pressure:** when load is taken from the pressure sensor, load = 0.001751 x pressure in mmHg - 0.0834 (`0x0C312C`, `0x0C3130`). These are stock engine numbers.
* **Pedal released** means under 0.001 %, and it ends at 0.252 % (`0x0C3444`..`0x0C3450`).
* **The undefined wastegate numbers** here are neutral: `0x0C0BB0`..`0x0C0BC4` are 0 or 100, so they cap and add nothing. The real wastegate limits are defined tables (item 126).
* **Fuel vapour valve:** opening while the loop is open rises by 0.0078 per step to 0.5 at most (`0x0C41F4`, `0x0C41F8`). It needs intake air under 55 °C (`0x0C4214`).
* **Outside pressure** is taken from the intake pressure in three ways: engine stopped for 625 passes (`0x0C30C4`), wide open throttle from 1000 to 6500 rpm (`0x0C34F4`, `0x0C34F8`), coasting in gear for 188 passes (`0x0C30CA`). It stays between 570 and 770 mmHg (`0x0C34E4`, `0x0C34E8`).
* **Cruise control** works on 30 to 265 km/h readings (`0x0C2248`, `0x0C224C`); its power demand stays within 0 to 320 (`0x0C22D8`, `0x0C22DC`).
* **Network faults** are only counted with the battery over 10.9 V (`0x0C4DF8`).
<!-- notes -->

| Address | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|
| `0x0C00E5` | u8 | 0 | same | **it** = 1 | `0x01D742` throttle_position_counts |
| `0x0C0208` | u8 | 6 | same | [5BFC] >= **it** | `0x011F16` ac_output |
| `0x0C0209` | u8 | 16 | same | [5BDA] >= ([5BD8] + **it**) | `0x01200A` ac_compressor_permission |
| `0x0C020A` | u8 | 62 | same | [5BDE] >= **it** | `0x01200A` ac_compressor_permission |
| `0x0C020B` | u8 | 32 | same | [5BFB] >= **it** | `0x01200A` ac_compressor_permission |
| `0x0C020C` | u8 | 32 | same | [5BFA] >= **it** | `0x01229E` ac_off_time |
| `0x0C020D` | u8 | 2 | same | [5BDF] >= **it**<br>[5BFF] >= **it** | `0x012472` ac_brake_press_timers |
| `0x0C020E` | u8 | 2 | same | [5BE0] >= **it**<br>[5C00] >= **it** | `0x012472` ac_brake_press_timers |
| `0x0C0210` | u16 | 938 | same | [20AC] > **it** | `0x0126D8` ac_factory_run_permit |
| `0x0C0212` | u16 | 306 | same | [67EC] >= **it** | `0x01200A` ac_compressor_permission |
| `0x0C0214` | u16 | 266 | same | [5BD8] = **it** or 266 or 0<br>returns **it** or 266 or 0 | `0x01229E` ac_off_time |
| `0x0C0216` | u16 | 266 | same | [5BD8] = 266 or **it** or 0<br>returns 266 or **it** or 0 | `0x01229E` ac_off_time |
| `0x0C0218` | u16 | 0 | same | [5BD8] = 266 or 266 or **it**<br>returns 266 or 266 or **it** | `0x01229E` ac_off_time |
| `0x0C021A` | u16 | 234 | same | [5BF4] >= **it** | `0x01229E` ac_off_time |
| `0x0C021C` | u16 | 0 | same | [67EC] >= **it** | `0x01229E` ac_off_time |
| `0x0C021E` | u16 | 34 | same | [5BF6] > **it** | `0x012472` ac_brake_press_timers |
| `0x0C0220` | u16 | 156 | same | [5BF8] > **it** | `0x012472` ac_brake_press_timers |
| `0x0C0222` | u16 | 37500 | same | [67EC] > **it** | `0x0124F0` ac_brake_press_counts |
| `0x0C0224` | u16 | 65535 | same | [67EC] > **it** | `0x0124F0` ac_brake_press_counts |
| `0x0C0226` | u16 | 0 | same | [5BDC] >= **it** | `0x012890` ac_state_settled |
| `0x0C0228` | u16 | 0 | same | [5BDC] >= **it** | `0x012890` ac_state_settled |
| `0x0C022C` | f32 | 2000 | same | **it** > [6624] | `0x0126D8` ac_factory_run_permit |
| `0x0C0230` | f32 | 2000 | same | **it** > [6624] | `0x0126D8` ac_factory_run_permit |
| `0x0C0234` | f32 | 725 | same | **it** > [6624] | `0x011F16` ac_output |
| `0x0C0238` | f32 | 3000 | same | **it** > [6624] | `0x01200A` ac_compressor_permission |
| `0x0C023C` | f32 | -28 | same | [6634] > **it** | `0x01200A` ac_compressor_permission |
| `0x0C0240` | f32 | 5 | same | max(([5BEC] - **it**), 0) > [64D8]<br>returns max(([5BEC] - **it**), 0) | `0x012198` ac_pedal_cut_edge |
| `0x0C0244` | f32 | 4 | same | **it** > [65FC] | `0x012198` ac_pedal_cut_edge |
| `0x0C0248` | f32 | 112 | same | **it** > [6350] | `0x012232` ac_coolant_block |
| `0x0C024C` | f32 | 111 | same | **it** > [6350] | `0x012232` ac_coolant_block |
| `0x0C0250` | f32 | 5800 | same | **it** > [6624] | `0x01227A` ac_rpm_block |
| `0x0C0254` | f32 | 5500 | same | **it** > [6624] | `0x01227A` ac_rpm_block |
| `0x0C0258` | f32 | 65 | same | **it** > [64D8] | `0x01229E` ac_off_time |
| `0x0C025C` | f32 | 75 | same | **it** > [64D8] | `0x01229E` ac_off_time |
| `0x0C0260` | f32 | 500 | same | **it** > [6624] | `0x012432` ac_switch_on_time |
| `0x0C0264` | f32 | 0 | same | **it** > [65FC] | `0x0124F0` ac_brake_press_counts |
| `0x0C0268` | f32 | 60 | same | **it** > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C026C` | f32 | 700 | same | **it** > [6898] | `0x0124F0` ac_brake_press_counts |
| `0x0C0270` | f32 | 600 | same | **it** > [6898] | `0x0124F0` ac_brake_press_counts |
| `0x0C0274` | f32 | 0 | same | **it** or 30 or 60 > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C0278` | f32 | 30 | same | 0 or **it** or 60 > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C027C` | f32 | 60 | same | 0 or 30 or **it** > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C0280` | f32 | 30 | same | **it** > [65FC] | `0x0126A4` |
| `0x0C0284` | f32 | 10 | same | **it** > [65FC] | `0x0126A4` |
| `0x0C0288` | f32 | -350 | same | [6210] > **it** | `0x0126A4` |
| `0x0C028C` | f32 | 120 | same | **it** > [6350] | `0x01278C` ac_hot_coolant_cut |
| `0x0C0290` | f32 | 120 | same | **it** > [6350] | `0x01278C` ac_hot_coolant_cut |
| `0x0C0354` | u8 | 0 | same | **it** = -1 | `0x012928` front_o2_use_permit |
| `0x0C0356` | u16 | 234 | same | [5C64] >= **it** | `0x012B16` front_o2_heater_duty |
| `0x0C0358` | u16 | 31 | same | [5C68] > **it** | `0x0129E6` front_o2_heater_mode |
| `0x0C035A` | u16 | 125 | same | [5C40] >= **it** | `0x0129E6` front_o2_heater_mode |
| `0x0C035C` | u16 | 195 | same | [67EE] >= **it** | `0x013108` front_o2_heater_pedal_stop |
| `0x0C035E` | u16 | 63 | same | [5C66] >= **it** | `0x013108` front_o2_heater_pedal_stop |
| `0x0C0360` | u16 | 1125 | same | [5C66] > **it** | `0x013108` front_o2_heater_pedal_stop |
| `0x0C0364` | f32 | 9 | same | **it** > [4130] | `0x012928` front_o2_use_permit |
| `0x0C0368` | f32 | 16 | same | **it** > [4130] | `0x012928` front_o2_use_permit |
| `0x0C036C` | f32 | -40 | same | **it** > [6350] | `0x012928` front_o2_use_permit |
| `0x0C0370` | f32 | 45 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C0374` | f32 | 50 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C0378` | f32 | 44 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C037C` | f32 | 49 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C0380` | f32 | 1 | same | [5C10] = max(([5C20] * [5C54]), **it**) | `0x012B16` front_o2_heater_duty |
| `0x0C0384` | f32 | 3 | same | [5C18] = limit(([5C14] + ([40C8] - 31) * -**it**), -100 to 1600)<br>[5C10] = (([5C18] + ([40C8] - 31) * **it**) + ([5C4C] - [40C8]) * 0.75) | `0x012B16` front_o2_heater_duty |
| `0x0C0388` | f32 | 31 | same | [5C18] = limit(([5C14] + ([40C8] - **it**) * -3), -100 to 1600)<br>[5C10] = (([5C18] + ([40C8] - **it**) * 3) + ([5C4C] - [40C8]) * 0.75) | `0x012B16` front_o2_heater_duty |
| `0x0C038C` | f32 | 0.1 | same | ([5C18] + ([40C8] - 31) * **it**) | `0x012B16` front_o2_heater_duty |
| `0x0C0390` | f32 | 0.75 | same | [5C10] = (([5C18] + ([40C8] - 31) * 3) + ([5C4C] - [40C8]) * **it**) | `0x012B16` front_o2_heater_duty |
| `0x0C0394` | f32 | 0.25 | same | smooth([5C10], [5C14], **it**) | `0x012B16` front_o2_heater_duty |
| `0x0C0398` | f32 | 1 | same | [5C1C] > smooth([5C10], [5C14], **it**)<br>smooth([5C10], [5C14], **it**) > 0 | `0x012B16` front_o2_heater_duty |
| `0x0C03A8` | f32 | 1625 | same | [5C3C] = **it**<br>[20B0] = **it** | `0x012F84` front_o2_dry_grams_wanted<br>`0x013274` front_o2_kept_defaults |
| `0x0C03AC` | f32 | 46 | same | **it** > [40C8] | `0x012928` front_o2_use_permit |
| `0x0C03B0` | f32 | 0.6 | same | [5C2C] = min(([5C2C] + **it**), 100) | `0x012EBE` front_o2_heater_output |
| `0x0C03B4` | f32 | 0.5 | same | **it** > [5C34] | `0x013108` front_o2_heater_pedal_stop |
| `0x0C03B8` | f32 | 36 | same | **it** > [64D8] | `0x013108` front_o2_heater_pedal_stop |
| `0x0C03BC` | f32 | 20 | same | **it** > [5C30] | `0x013108` front_o2_heater_pedal_stop |
| `0x0C0BAC` | u8 | 0 | same | **it** = 0 | `0x013D58` wastegate_duty |
| `0x0C0BB0` | f32 | 0 | same | **it** > [65FC] | `0x01383C` wastegate_duty_runner |
| `0x0C0BB4` | f32 | 0 | same | [5C98] = **it** | `0x01383C` wastegate_duty_runner |
| `0x0C0BB8` | f32 | 100 | same | [5CBC] = max(([5CC0] - 0), **it**) | `0x013D58` wastegate_duty |
| `0x0C0BBC` | f32 | 0 | same | [5CBC] = max(([5CC0] - **it**), 100) | `0x013D58` wastegate_duty |
| `0x0C0BC0` | f32 | 0 | same | [5CBC] = min(([5CC0] + **it**), [5CB4]) | `0x013D58` wastegate_duty |
| `0x0C0BC4` | f32 | 0 | same | [5CE0] = min(([5CE0] + **it**), [5CDC]) | `0x013D58` wastegate_duty |
| `0x0C0C04` | f32 | 1260 | same | [5CA8] = **it** or (((([5CE8] * [5CF0]) * [5CEC]) * [5CF4]) * [5CF8]) | `0x0139F0` |
| `0x0C0C10` | f32 | 1 | same | [5CFC] = max(([5CFC] - **it**), 1)<br>returns max(([5CFC] - **it**), 1) | `0x013B1A` target_boost_gear_factor_13B1A |
| `0x0C148C` | u8 | 0 | same | **it** = 90<br>returns **it** or [7C9D] or table 0AAA40 | `0x015672` msg_rpm_near_resume_5DD9 |
| `0x0C148F` | u8 | 90 | same | **it** = 90 | `0x014A18` can_tx_0x600_pack |
| `0x0C1492` | u8 | 190 | same | ? >= **it** | `0x0166BA` start_delay_counter_189_calls |
| `0x0C1493` | u8 | 42 | same | [5D23] = **it** or 42 | `0x015A06` can_pack_const_42 |
| `0x0C1494` | u8 | 42 | same | [5D23] = 42 or **it** | `0x015A06` can_pack_const_42 |
| `0x0C1495` | u8 | 0 | same | [6812] >= **it** | `0x0158EC` shift_hint_done |
| `0x0C1496` | u8 | 20 | same | [5D24] = **it** or ([5D24] + -1) or 0 | `0x015AD2` can_0x600_bit1_indicator |
| `0x0C1497` | u8 | 63 | same | **it** >= -128<br>[5FB4] >= (**it** + [FF80])<br>? > (-128 - **it**) or 0 | `0x01856A` gear_set_select_5FB8 |
| `0x0C1498` | u8 | 3 | same | [5EF8] or **it** or 1 or 0 > 7 | `0x016FAA` can514_620_read |
| `0x0C1499` | u8 | 0 | same | **it** = 0 | `0x017A46` rx620_blower_select |
| `0x0C149A` | u8 | 30 | same | [5F08] >= **it**<br>[5F09] >= **it**<br>[5F0A] >= **it** | `0x016FAA` can514_620_read |
| `0x0C149B` | u8 | 250 | same | [5EF5] = **it** | `0x017758` can514_620_init |
| `0x0C149E` | u16 | 15375 | same | [5D74] >= **it** | `0x014F8E` msg_cold_start_5D79 |
| `0x0C14A2` | u16 | 20 | same | [5DEC] >= **it** | `0x015D58` sidrive_reset_flag |
| `0x0C14A4` | u16 | 0 | same | [5E3C] >= **it** | `0x015D58` sidrive_reset_flag |
| `0x0C14A6` | u16 | 1000 | same | [5E46] >= **it**<br>[5E46] >= 5000 or **it** | `0x016580` can_bus_fault_watch |
| `0x0C14A8` | u16 | 436 | same | [5E4A] >= **it** | `0x016580` can_bus_fault_watch |
| `0x0C14AA` | u16 | 377 | same | [5E20] > **it** | `0x0163A6` post_65C2_hold |
| `0x0C14AC` | u16 | 250 | same | [5DC2] >= **it** | `0x015924` shift_hint_state |
| `0x0C14AE` | u16 | 375 | same | [5DC0] >= **it** | `0x015924` shift_hint_state |
| `0x0C14B4` | f32 | 0.26 | same | [5D94] = max((([620C] - [5CA8]) * **it**), 0)<br>returns max((([620C] - [5CA8]) * **it**), 0) | `0x014DEE` compute_5D8C_from_8558_pressure_term_floor_addend |
| `0x0C14B8` | f32 | -40 | same | **it** > [6350] | `0x0150D0` msg_very_cold_5D7A |
| `0x0C14BC` | f32 | -40 | same | **it** > [6350] | `0x0150D0` msg_very_cold_5D7A |
| `0x0C14C0` | f32 | 35 | same | **it** > [6354] | `0x014F8E` msg_cold_start_5D79 |
| `0x0C14C4` | f32 | 15 | same | **it** > [6354] | `0x014F8E` msg_cold_start_5D79 |
| `0x0C14C8` | f32 | 5 | same | **it** > ([6350] - [6354]) | `0x014F8E` msg_cold_start_5D79 |
| `0x0C14CC` | f32 | 10 | same | **it** > ([6350] - [6354]) | `0x014F8E` msg_cold_start_5D79 |
| `0x0C14D0` | f32 | 9.025 | same | [5D1C] = (((([7D94] * **it**) * [6624]) * 2e-06) / 60)<br>[5D1C] = ((((([7D94] / [5E2C]) * **it**) * [6624]) * 2e-06) / 60) | `0x014A18` can_tx_0x600_pack |
| `0x0C14E4` | f32 | 56 | same | **it** > [6350] | `0x015D30` msg_warm_coasting_5D82 |
| `0x0C14E8` | f32 | 1 | same | **it** > [64D8] | `0x015D30` msg_warm_coasting_5D82 |
| `0x0C14EC` | f32 | 120 | same | **it** > [64D8] | `0x015DB6` sidrive_reset_count |
| `0x0C14F0` | f32 | 1 | same | [5DE4] = smooth([65FC], [5DE4], **it**)<br>returns smooth([65FC], [5DE4], **it**) | `0x015EAC` speed_change_step |
| `0x0C150C` | f32 | -300 | same | -300 or -300 or -300 or **it** > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1510` | f32 | 0 | same | 0 or 0 or 0 or **it** > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1514` | f32 | -300 | same | -300 or -300 or **it** or -300 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1518` | f32 | 0 | same | 0 or 0 or **it** or 0 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C151C` | f32 | -300 | same | -300 or **it** or -300 or -300 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1520` | f32 | 0 | same | 0 or **it** or 0 or 0 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1524` | f32 | -300 | same | **it** or -300 or -300 or -300 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1528` | f32 | 0 | same | **it** or 0 or 0 or 0 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C152C` | f32 | 9 | same | **it** > [4130] | `0x016558` battery_low_5E45 |
| `0x0C1530` | f32 | 9.5 | same | **it** > [4130] | `0x016558` battery_low_5E45 |
| `0x0C1534` | f32 | 10 | same | **it** > [6350] | `0x014E8A` msg_warm_5DD7 |
| `0x0C1538` | f32 | 139 | same | hysteresis([6350], 140, (140 - **it**)) = 1<br>[5D9E] = ? | `0x01511C` torque_cap_not_able |
| `0x0C153C` | f32 | 140 | same | hysteresis([6350], **it**, (**it** - 139)) = 1<br>[5D9E] = ? | `0x01511C` torque_cap_not_able |
| `0x0C1540` | f32 | -40 | same | **it** > [6350] | `0x0164BA` coolant_very_cold_5DA4 |
| `0x0C1544` | f32 | -39 | same | **it** > [6350] | `0x0164BA` coolant_very_cold_5DA4 |
| `0x0C1548` | f32 | 1350 | same | **it** > [6624] | `0x0164DC` rpm_too_low_5D9F |
| `0x0C154C` | f32 | 1375 | same | **it** > [6624] | `0x0164DC` rpm_too_low_5D9F |
| `0x0C1550` | f32 | -40 | same | hysteresis([6350], -39, (-39 - **it**)) = 1 | `0x0152A4` cylinder_cut_not_able |
| `0x0C1554` | f32 | -39 | same | hysteresis([6350], **it**, (**it** - -40)) = 1 | `0x0152A4` cylinder_cut_not_able |
| `0x0C1558` | f32 | -5 | same | **it** > [6350] | `0x0164FE` coolant_cold_5DA1 |
| `0x0C155C` | f32 | 0 | same | **it** > [6350] | `0x0164FE` coolant_cold_5DA1 |
| `0x0C1560` | f32 | 1700 | same | hysteresis([620C], 1720, (1720 - **it**)) = 1 | `0x0152A4` cylinder_cut_not_able |
| `0x0C1564` | f32 | 1720 | same | hysteresis([620C], **it**, (**it** - 1700)) = 1 | `0x0152A4` cylinder_cut_not_able |
| `0x0C1568` | f32 | 99.2 | same | hysteresis([7D04], 99.61, (99.61 - **it**)) = 1<br>[5DA3] = ? | `0x0152A4` cylinder_cut_not_able |
| `0x0C156C` | f32 | 99.61 | same | hysteresis([7D04], **it**, (**it** - 99.2)) = 1<br>[5DA3] = ? | `0x0152A4` cylinder_cut_not_able |
| `0x0C1570` | f32 | 1 | same | [5E34] = table 0AAA4C<br>[5DCC] = ([63F8] * **it**) or [5DCC] or ([63F8] * **it** or 1) | `0x015820` shift_hint_rpm |
| `0x0C157C` | f32 | 1 | same | ([63F8] * 1 or 1 or 1 or **it**) | `0x015820` shift_hint_rpm |
| `0x0C1580` | f32 | 1 | same | ([63F8] * 1 or 1 or **it** or 1) | `0x015820` shift_hint_rpm |
| `0x0C1584` | f32 | 1 | same | [5DCC] = ([63F8] * 1) or [5DCC] or ([63F8] * 1 or **it**) | `0x015820` shift_hint_rpm |
| `0x0C1588` | f32 | 1 | same | [5DC4] = [5E34] or max(([5DC4] - **it**), [5E34]) or [5DC4]<br>[5DC8] = ([5E34] - [5E38]) or ([5E34] or max(([5DC4] - **it**), [5E34]) - [5E38]) | `0x015820` shift_hint_rpm |
| `0x0C158C` | f32 | 10 | same | **it** > [65FC] | `0x015924` shift_hint_state |
| `0x0C1590` | f32 | 107 | same | **it** > [65FC] | `0x015AD2` can_0x600_bit1_indicator |
| `0x0C1594` | f32 | 2 | same | [5D64] = **it** | `0x01539C` msg_plate_percent |
| `0x0C159C` | f32 | 1 | same | [5FA0] = ([5F64] * 1.039) or ([5F64] * 1.039 or **it**)<br>[5FA4] = ([5F68] * 1.039) or ([5F68] * 1.039 or **it**)<br>[5FA8] = ([5F6C] * 1.039) or ([5F6C] * 1.039 or **it**) | `0x01846A` speeds_scale_by_5F03 |
| `0x0C15A0` | f32 | 8 | same | **it** > [4130] | `0x016FAA` can514_620_read |
| `0x0C21AC` | u8 | 8 | same | **it** > 20 | `0x018DC0` cruise_speed_and_error |
| `0x0C21AD` | u8 | 30 | same | [606C] >= **it** | `0x018DC0` cruise_speed_and_error |
| `0x0C21AE` | u8 | 2 | same | **it** = 0<br>**it** = 1<br>**it** = 2 | `0x0190B0` hold_ctl_init_records_and_window |
| `0x0C21AF` | u8 | 0 | same | **it** = 1 | `0x019460` cruise_gain_climb |
| `0x0C21B0` | u8 | 1 | same | **it** = 0 | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C21B1` | u8 | 10 | same | [6152] > **it** | `0x01A50C` hold_ctl_rise_monitor_616A |
| `0x0C21B2` | u8 | 10 | same | [6153] > **it** | `0x01A50C` hold_ctl_rise_monitor_616A |
| `0x0C21B3` | u8 | 5 | same | argument r5 of 0x01B7C4: **it** | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C21B4` | u8 | 5 | same | argument r5 of 0x01B7C4: **it**<br>(0x01B7C4() + **it**) | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C21B5` | u8 | 5 | same | argument r5 of 0x01B7C4: **it** | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C21B6` | u8 | 1 | same | **it** = 1 | `0x01BAB0` cruise_lamps |
| `0x0C21B8` | u8 | 10 | same | [5F0C] >= **it**<br>[5F0D] >= **it**<br>[5F10] >= **it** | `0x016FAA` can514_620_read |
| `0x0C21B9` | u8 | 2 | same | [5EDA] = **it** | `0x017A72` const_2_to_5EDA |
| `0x0C21C0` | u16 | 4 | same | [606A] >= **it**<br>[6188] >= **it** | `0x018DC0` cruise_speed_and_error<br>`0x01A50C` hold_ctl_rise_monitor_616A |
| `0x0C21C2` | u16 | 3 | same | [5FEC] >= **it** | `0x01871E` cruise_switch_bits_4484 |
| `0x0C21C4` | u16 | 6 | same | [5FDA] >= **it** | `0x0187B0` cruise_main_debounce |
| `0x0C21C6` | u16 | 38 | same | [5FDC] >= **it** | `0x0187F0` cruise_rearm_delays |
| `0x0C21C8` | u16 | 38 | same | [5FDE] >= **it** | `0x0187F0` cruise_rearm_delays |
| `0x0C21CA` | u16 | 2 | same | [5FE4] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21CC` | u16 | 2 | same | [5FE6] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21CE` | u16 | 2 | same | [5FE8] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D0` | u16 | 6 | same | [5FEE] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D2` | u16 | 3 | same | [5FE0] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D4` | u16 | 3 | same | [5FE2] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D6` | u16 | 3 | same | [5FEA] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D8` | u16 | 3 | same | [5FF0] >= **it** | `0x018BD2` cruise_buttons_released |
| `0x0C21DA` | u16 | 16 | same | [6114] = **it** | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C21DC` | u16 | 375 | same | [611A] >= **it** | `0x019460` cruise_gain_climb |
| `0x0C21DE` | u16 | 16 | same | [6116] = **it** | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C21E0` | u16 | 375 | same | [611C] >= **it** | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C21E2` | u16 | 375 | same | [6122] >= **it** | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C21E4` | u16 | 375 | same | [6124] >= **it** | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C21E6` | u16 | 125 | same | [611E] >= **it** | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C21E8` | u16 | 1 | same | [6118] = **it** | `0x0193F0` hold_ctl_output_stage_runner |
| `0x0C21EA` | u16 | 63 | same | [6120] >= **it** | `0x019D7A` hold_power_rate_limit |
| `0x0C21EC` | u16 | 0 | same | **it** = 0 | `0x01A1B8` hold_ctl_override_flag_6154 |
| `0x0C21EE` | u16 | 9375 | same | [6148] >= **it** | `0x01A220` hold_ctl_flag_616F_from_6148 |
| `0x0C21F0` | u16 | 0 | same | **it** = 0 | `0x01A220` hold_ctl_flag_616F_from_6148 |
| `0x0C21F2` | u16 | 0 | same | **it** = 0 | `0x01A2B0` hold_ctl_deviation_counter_614A |
| `0x0C21F4` | u16 | 9375 | same | [614A] >= **it**<br>[6170] = ? | `0x01A31C` hold_ctl_flag_6170_from_614A |
| `0x0C21F6` | u16 | 8 | same | [8C98] > **it** | `0x01A32E` hold_ctl_stuck_button_6168 |
| `0x0C21F8` | u16 | 20 | same | [617C] > **it** | `0x01A32E` hold_ctl_stuck_button_6168 |
| `0x0C21FA` | u16 | 19 | same | [6150] >= **it**<br>[617E] >= **it**<br>[6180] >= **it** | `0x01A32E` hold_ctl_stuck_button_6168 |
| `0x0C21FC` | u16 | 125 | same | [6196] > **it** | `0x01A60E` hold_ctl_unit_braking_616C |
| `0x0C21FE` | u16 | 38 | same | [614C] >= **it** | `0x01AB1A` cruise_hold_buttons |
| `0x0C2200` | u16 | 38 | same | [614E] >= **it** | `0x01AB1A` cruise_hold_buttons |
| `0x0C2202` | u16 | 15 | same | [618E] >= **it**<br>[6190] >= **it** | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C2204` | u16 | 15 | same | [618A] >= **it** | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C2206` | u16 | 15 | same | [618C] >= **it** | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C2208` | u16 | 1 | same | [6194] >= **it**<br>[6192] >= **it** | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C220A` | u16 | 0 | same | **it** = -1 | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C220C` | u16 | 1 | same | [61B4] >= **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C220E` | u16 | 16 | same | [61B4] >= **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C2210` | u16 | 375 | same | [61BE] > **it** | `0x01BAB0` cruise_lamps |
| `0x0C2212` | u16 | 125 | same | [61BA] >= **it** | `0x01BAB0` cruise_lamps |
| `0x0C2214` | u16 | 125 | same | [8C98] > **it** | `0x01BC4C` cruise_unit_fault_61C4 |
| `0x0C2216` | u16 | 125 | same | [61C6] >= **it** | `0x01BC4C` cruise_unit_fault_61C4 |
| `0x0C2228` | u16 | 5000 | same | [5E46] >= **it** or 1000 | `0x016580` can_bus_fault_watch |
| `0x0C222A` | u16 | 750 | same | [67EC] >= **it** | `0x016580` can_bus_fault_watch |
| `0x0C2240` | f32 | 1.06 | same | 30 > smooth(([5FA0] * **it**), [6000], table 0AADCC)<br>265 > smooth(([5FA0] * **it**), [6000], table 0AADCC)<br>-0.1 > (smooth(([5FA0] * **it**), [6000], table 0AADCC) - ?) | `0x018DC0` cruise_speed_and_error |
| `0x0C2244` | f32 | 1.06 | same | [605C] = ([5FA0] * 1.06) or ([5FA0] * 1.06 or **it**) | `0x018DC0` cruise_speed_and_error |
| `0x0C2248` | f32 | 30 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C224C` | f32 | 265 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C2250` | f32 | -0.1 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C2254` | f32 | 0.1 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C2258` | f32 | 0.1 | same | [6054] = smooth([6050], [6054], **it**) | `0x018DC0` cruise_speed_and_error |
| `0x0C225C` | f32 | 10 | same | **it** > \|[5FA0] - [6058]\| | `0x018DC0` cruise_speed_and_error |
| `0x0C2260` | f32 | 0.1 | same | [6064] = limit(smooth([6624], [6064], **it**), 1500 to 8000) | `0x018DC0` cruise_speed_and_error |
| `0x0C2264` | f32 | 1500 | same | [6064] = limit(smooth([6624], [6064], 0.1), **it** to 8000) | `0x018DC0` cruise_speed_and_error |
| `0x0C2268` | f32 | 8000 | same | [6064] = limit(smooth([6624], [6064], 0.1), 1500 to **it**) | `0x018DC0` cruise_speed_and_error |
| `0x0C226C` | f32 | 0.05 | same | **it** > \|[61B0] - [6100]\| | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C2270` | f32 | 0 | same | **it** > ([5FFC] - [61B0]) | `0x019460` cruise_gain_climb |
| `0x0C2274` | f32 | -0.3 | same | **it** > [6054] | `0x019460` cruise_gain_climb |
| `0x0C2278` | f32 | 0 | same | **it** > -([5FFC] - [61B0]) | `0x019460` cruise_gain_climb |
| `0x0C227C` | f32 | 0.1 | same | **it** > [6054] | `0x019460` cruise_gain_climb |
| `0x0C2280` | f32 | 0.125 | same | [6070] = smooth([60F0], [6070], **it**) or smooth(1, [6070], 0.042) | `0x019460` cruise_gain_climb |
| `0x0C2284` | f32 | 0.042 | same | [6070] = smooth([60F0], [6070], 0.125) or smooth(1, [6070], **it**) | `0x019460` cruise_gain_climb |
| `0x0C2288` | f32 | 0.75 | same | [60B0] = smooth([60C8], [60B0], **it**)<br>returns smooth([60C8], [60B0], **it**) | `0x019566` hold_ctl_factor_60B0_lag |
| `0x0C228C` | f32 | -320 | same | [6090] = limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), **it** to 320)<br>returns limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), **it** to 320) | `0x01962C` hold_ctl_proportional_term_6090 |
| `0x0C2290` | f32 | 320 | same | [6090] = limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), -320 to **it**)<br>returns limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), -320 to **it**) | `0x01962C` hold_ctl_proportional_term_6090 |
| `0x0C2294` | f32 | 8.1 | same | ([6094] - [60BC]) > **it** | `0x019720` cruise_target_step_power |
| `0x0C2298` | f32 | 1 | same | -([5FFC] - [61B0]) > **it** | `0x019720` cruise_target_step_power |
| `0x0C229C` | f32 | 1 | same | ([5FFC] - [61B0]) > **it** | `0x019720` cruise_target_step_power |
| `0x0C22A0` | f32 | 8 | same | ([6094] - [6080]) > **it** | `0x019720` cruise_target_step_power |
| `0x0C22A4` | f32 | 1 | same | **it** > -([5FFC] - [61B0]) | `0x019720` cruise_target_step_power |
| `0x0C22A8` | f32 | 1 | same | **it** > ([5FFC] - [61B0]) | `0x019720` cruise_target_step_power |
| `0x0C22AC` | f32 | 0 | same | [6098] = (**it** * [60D4]) | `0x019720` cruise_target_step_power |
| `0x0C22B0` | f32 | 0 | same | [6098] = (**it** * [60D4]) | `0x019720` cruise_target_step_power |
| `0x0C22B4` | f32 | 0.05 | same | **it** > \|[61B0] - [6100]\| | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C22B8` | f32 | 0 | same | **it** > -([61B0] - [5FFC]) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22BC` | f32 | -0.3 | same | **it** > [6054] | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22C0` | f32 | 0 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22C4` | f32 | 0.1 | same | **it** > [6054] | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22C8` | f32 | 0.125 | same | [6078] = smooth([60F4], [6078], **it**) or smooth(1, [6078], 0.2) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22CC` | f32 | 0.2 | same | [6078] = smooth([60F4], [6078], 0.125) or smooth(1, [6078], **it**) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22D0` | f32 | 0.5 | same | **it** > \|[61B0] - [6100]\| | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C22D4` | f32 | 0.5 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22D8` | f32 | 0 | same | **it** > [6088]<br>[609C] = limit((([6090] + [6080]) * [60B4]), **it** to 320)<br>returns limit((([6090] + [6080]) * [60B4]), **it** to 320) | `0x01991A` hold_ctl_gain_6078_integrator_6080<br>`0x019D3E` hold_ctl_demand_609C |
| `0x0C22DC` | f32 | 320 | same | **it** > [6088]<br>[609C] = limit((([6090] + [6080]) * [60B4]), 0 to **it**)<br>returns limit((([6090] + [6080]) * [60B4]), 0 to **it**) | `0x01991A` hold_ctl_gain_6078_integrator_6080<br>`0x019D3E` hold_ctl_demand_609C |
| `0x0C22E0` | f32 | 0 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22E4` | f32 | 0 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22E8` | f32 | 0 | same | **it** > \|[61B0] - [6104]\| | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22EC` | f32 | 0.05 | same | **it** > \|[20CC] - [61B0]\| | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22F0` | f32 | 320 | same | [6080] > **it** | `0x01912E` hold_ctl_flags_and_16pass_scheduler |
| `0x0C22F4` | f32 | 0 | same | [6080] = 0 or limit((0x019FF0() + [6110]), **it** to 320) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22F8` | f32 | 320 | same | [6080] = 0 or limit((0x019FF0() + [6110]), 0 to **it**) | `0x01991A` hold_ctl_gain_6078_integrator_6080 |
| `0x0C22FC` | f32 | 0.5 | same | **it** > \|[6088] - [609C]\| | `0x019D7A` hold_power_rate_limit |
| `0x0C2300` | f32 | 10 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2304` | f32 | 0.5 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2308` | f32 | 30 | same | **it** > ([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C230C` | f32 | 2 | same | **it** > ([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2310` | f32 | 10 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2314` | f32 | 0.5 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2318` | f32 | 1 | same | ([6088] + **it**)<br>min(([6088] + **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C231C` | f32 | 0.6 | same | ([6088] + **it**)<br>min(([6088] + **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2320` | f32 | 4 | same | ([6088] - **it**)<br>max(([6088] - **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2324` | f32 | 0.8 | same | ([6088] - **it**)<br>max(([6088] - **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2328` | f32 | 1 | same | [6088] = 0 or min(([6088] + **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C232C` | f32 | 0.6 | same | ([6088] + **it**)<br>min(([6088] + **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2330` | f32 | 350 | same | limit([610C], 0 to 350 or 350 or **it**) | `0x019F8E` hold_ctl_torque_floor_60AC |
| `0x0C2334` | f32 | 350 | same | [60AC] = limit([610C], 0 to **it**)<br>returns limit([610C], 0 to **it**) | `0x019F8E` hold_ctl_torque_floor_60AC |
| `0x0C2338` | f32 | 350 | same | limit([610C], 0 to 350 or **it** or 350) | `0x019F8E` hold_ctl_torque_floor_60AC |
| `0x0C233C` | f32 | 15 | same | **it** > ([5FFC] - [61B0]) | `0x01A2B0` hold_ctl_deviation_counter_614A |
| `0x0C2340` | f32 | 15 | same | **it** > -([5FFC] - [61B0]) | `0x01A2B0` hold_ctl_deviation_counter_614A |
| `0x0C2344` | f32 | 320 | same | [6088] > **it** | `0x01A2B0` hold_ctl_deviation_counter_614A |
| `0x0C2348` | f32 | 400 | same | **it** > [620C] | `0x01A2B0` hold_ctl_deviation_counter_614A |
| `0x0C234C` | f32 | 1 | same | **it** > \|[5FFC] - [612C]\| | `0x01A50C` hold_ctl_rise_monitor_616A |
| `0x0C2350` | f32 | 37 | same | [6134] = 37 or **it** | `0x01A694` cruise_speed_limits_load |
| `0x0C2354` | f32 | 37 | same | [6134] = **it** or 37 | `0x01A694` cruise_speed_limits_load |
| `0x0C2358` | f32 | 144 | same | [6138] = 144 or **it** | `0x01A694` cruise_speed_limits_load |
| `0x0C235C` | f32 | 144 | same | [6138] = **it** or 144 | `0x01A694` cruise_speed_limits_load |
| `0x0C2360` | f32 | 0 | same | **it** > [5F30]<br>[61B0] = limit([5F30], **it** to [20CC]) | `0x01A6B8` hold_ctl_unit_target_low_616D<br>`0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C2364` | f32 | 6600 | same | **it** > [6624] | `0x01A7A4` hold_floor_permit |
| `0x0C2368` | f32 | 200 | same | **it** > [6634] | `0x01A7A4` hold_floor_permit |
| `0x0C236C` | f32 | 32 | same | **it** > [5FFC] | `0x01A7A4` hold_floor_permit |
| `0x0C2370` | f32 | 255 | same | **it** > [5FFC] | `0x01A7A4` hold_floor_permit |
| `0x0C2374` | f32 | 0 | same | **it** > [5FFC] | `0x01A8F4` cruise_forget_set_speed_test |
| `0x0C2378` | f32 | 6.8 | same | [613C] = 6.8 or **it** | `0x01A946` cruise_speed_steps_load |
| `0x0C237C` | f32 | 6.8 | same | [613C] = **it** or 6.8 | `0x01A946` cruise_speed_steps_load |
| `0x0C2380` | f32 | 1.6 | same | [6140] = **it** | `0x01A946` cruise_speed_steps_load |
| `0x0C2384` | f32 | 1.6 | same | [6144] = **it** | `0x01A946` cruise_speed_steps_load |
| `0x0C2388` | f32 | 32 | same | **it** > [5FFC] | `0x01AA7E` hold_resume_request |
| `0x0C238C` | f32 | 2.5 | same | **it** > ([20CC] - [5FFC])<br>**it** > -([20CC] - [5FFC]) | `0x01AB1A` cruise_hold_buttons |
| `0x0C2390` | f32 | 230 | same | [20C4] = limit(?, 0 to **it**) | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C2394` | f32 | 0.241 | same | a cell = (limit((limit((limit([5FFC], [6134] to [6138]) - [6144]), [6134] to [6138]) + [6140]), [6134] to [6138]) - **it**) | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C2398` | f32 | 40 | same | a cell = ([20C4] - **it**) | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C239C` | f32 | 15 | same | a cell = ([5FFC] - **it**) | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C23A0` | f32 | 0.241 | same | a cell = (limit([5FFC], [6134] to [6138]) - **it**) | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update |
| `0x0C23A4` | f32 | 100 | same | [20C4] = min([5FFC], **it**) or 0<br>[20CC] = min([5FFC], **it**) or 0 | `0x01B640` hold_ctl_setpoint_records_reseed |
| `0x0C23A8` | f32 | 0 | same | [61B0] = **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23AC` | f32 | 0.001 | same | **it** > ([20C4] - [61B0]) | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23B0` | f32 | 2 | same | **it** > ([61B0] - [20C4]) | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23B4` | f32 | 2 | same | **it** > \|[20C4] - [5FFC]\| | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23B8` | f32 | 6 | same | ([20C4] - [5FFC]) > **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23BC` | f32 | 2 | same | [5FFC] > ([61B0] + **it**) | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23C0` | f32 | 3 | same | ([61B0] - **it**) > [5FFC] | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23C4` | f32 | 0.2 | same | argument f6 of 0x01B9FC: **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23C8` | f32 | 3 | same | argument f6 of 0x01BA18: **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23CC` | f32 | 6 | same | argument f6 of 0x01B9FC: **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C23D0` | f32 | 0.256 | same | argument f6 of 0x01B9FC: **it** | `0x01B828` hold_ctl_target_speed_61B0 |
| `0x0C302C` | u8 | 32 | same | [63AD] >= **it** | `0x01FD58` rear_o2_active_test |
| `0x0C302D` | u8 | 8 | same | [6438] >= **it** | `0x020426` airflow_8call_delta |
| `0x0C302E` | u8 | 125 | same | [6419] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C302F` | u8 | 0 | same | **it** = 90 | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3030` | u8 | 13 | same | [6418] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3031` | u8 | 13 | same | [6418] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3032` | u8 | 2 | same | [6810] >= **it** | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3033` | u8 | 5 | same | [6810] > **it** | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3034` | u8 | 0 | same | **it** = 90 | `0x02538C` sai_pressure_rise_learn |
| `0x0C3035` | u8 | 1 | same | **it** = 1 | `0x0252D4` sai_cut_recent_flag |
| `0x0C3036` | u8 | 90 | same | **it** = 90<br>**it** = -91<br>**it** = -86 | `0x026104` equipment_bits_set |
| `0x0C3037` | u8 | 3 | same | [61E4] = **it** | `0x01CB68` equipment_bits_unpack |
| `0x0C3038` | u8 | 2 | same | [61E5] = **it** | `0x01CB68` equipment_bits_unpack |
| `0x0C3039` | u8 | 2 | same | [61E6] = **it** | `0x01CB68` equipment_bits_unpack |
| `0x0C303A` | u8 | 0 | same | [61F4] = **it** | `0x01CF0C` option_byte_61F4_load |
| `0x0C303B` | u8 | 4 | same | **it** > 5 | `0x01EFAA` sample_history_and_means |
| `0x0C303C` | u8 | 10 | same | [6454] > **it**<br>[6454] >= **it** | `0x0207FA` |
| `0x0C303D` | u8 | 4 | same | [64F2] >= **it** | `0x021338` pedal_sensor_smoothing |
| `0x0C303E` | u8 | 250 | same | [67EC] > **it** | `0x022760` switch_block_update |
| `0x0C303F` | u8 | 85 | same | **it** = -86 | `0x022760` switch_block_update |
| `0x0C3040` | u8 | 7 | same | **it** = -1<br>[65E1] >= **it** | `0x022760` switch_block_update |
| `0x0C3041` | u8 | 90 | same | **it** = 90 | `0x022760` switch_block_update |
| `0x0C3042` | u8 | 90 | same | **it** = 90 | `0x022760` switch_block_update |
| `0x0C3043` | u8 | 2 | same | [6810] >= **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C3044` | u8 | 5 | same | [6810] > **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C3045` | u8 | 90 | same | **it** = 90 | `0x0250FC` atm_estimate_coasting |
| `0x0C3046` | u8 | 255 | same | [69D0] >= **it** | `0x026470` unused_request_clear |
| `0x0C3048` | u16 | 4096 | same | (**it** * (? - 0)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C304A` | u16 | 5120 | same | (**it** * (? - 819)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C304C` | u16 | 625 | same | [67EC] >= **it** | `0x01FAFC` fuel_level_average |
| `0x0C304E` | u16 | 12 | same | [6394] >= **it** | `0x01FAFC` fuel_level_average |
| `0x0C3050` | u16 | 64 | same | [6396] >= **it** | `0x01FAFC` fuel_level_average |
| `0x0C3052` | u16 | 0 | same | [67EC] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3054` | u16 | 0 | same | [67EC] > **it** | `0x021B64` front_o2_hot_flags |
| `0x0C3056` | u16 | 91 | same | [2F80] >= **it** | `0x021FE0` air_pump_pressure_rise |
| `0x0C3058` | u16 | 1 | same | argument r6 of 0x0BEA6C: **it** | `0x022292` sai_pressure_offsets |
| `0x0C305A` | u16 | 25 | same | [2220] = **it** or ([2220] - 0) or 0<br>returns **it** or ([2220] - 0) or 0 | `0x0231C2` start_hold_init |
| `0x0C305C` | u16 | 0 | same | [2220] > **it**<br>[2220] = 25 or ([2220] - **it**) or 0<br>returns 25 or ([2220] - **it**) or 0 | `0x0231C2` start_hold_init |
| `0x0C305E` | u16 | 63 | same | **it** > [67EC] | `0x023BA4` start_stumble_detect |
| `0x0C3060` | u16 | 1250 | same | [67EC] > **it**<br>[67EC] >= **it** | `0x023B18`<br>`0x023BA4` start_stumble_detect |
| `0x0C3062` | u16 | 0 | same | [67EC] >= **it** | `0x023D60` start_rpm_sum_detect_off |
| `0x0C3064` | u16 | 250 | same | [67EC] >= **it** | `0x024150` coldest_temp_since_start |
| `0x0C3066` | u16 | 938 | same | [6834] >= **it** | `0x02423E` coldest_temp_keep |
| `0x0C3068` | u16 | 62 | same | [6900] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C306A` | u16 | 62 | same | [6902] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C306C` | u16 | 15 | same | [6904] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C306E` | u16 | 15 | same | [68E8] > **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C3070` | u16 | 0 | same | [365C] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C3072` | u16 | 32 | same | [6906] = **it** | `0x0252D4` sai_cut_recent_flag |
| `0x0C3074` | u16 | 1024 | same | ([691C] + 1) >= **it**<br>[691C] = **it** | `0x0258DE` outside_air_driving_gate<br>`0x025848` intake_heat_start_values |
| `0x0C3076` | u16 | 7500 | same | [67EC] > **it** | `0x0258DE` outside_air_driving_gate |
| `0x0C3078` | u16 | 3 | same | [6250] >= **it**<br>[6250] = **it** | `0x01DAAE` tipin_g3_gate_6254<br>`0x01DA98` gate_6250_block_init |
| `0x0C307A` | u16 | 0 | same | (4096 * (? - **it**)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C307C` | u16 | 819 | same | (5120 * (? - **it**)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C307E` | u16 | 538 | same | [6242] >= **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3080` | u16 | 542 | same | [6242] >= **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3082` | u16 | 900 | same | [6242] > **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3084` | u16 | 904 | same | [6242] > **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3086` | u16 | 27 | same | argument r6 of 0x0BDD5A: (32768 - **it**)<br>(32768 - **it**)<br>(**it** + 32768) | `0x01D85A` throttle_sensor_match |
| `0x0C3088` | u16 | 16384 | same | argument r6 of 0x0BDD1C: **it** | `0x01D85A` throttle_sensor_match |
| `0x0C308A` | u16 | 98 | same | [6242] >= (table 0AAF3C - **it**) | `0x01DA36` throttle_fine_top |
| `0x0C308C` | u16 | 3 | same | argument r5 of 0x01EF78: **it** | `0x01ED6C` keyon_sample_pass |
| `0x0C308E` | u16 | 8 | same | [8C98] >= **it** | `0x01F148` keyon_sample_store |
| `0x0C3090` | u16 | 3 | same | argument r5 of 0x01EF78: (446 + **it**)<br>(446 + **it**) | `0x01EDD4` keyoff_rest_pass |
| `0x0C3092` | u16 | 8 | same | [627A] >= (446 + **it**) | `0x01F20E` keyoff_rest_store |
| `0x0C3094` | u16 | 4 | same | [62CC] > **it** | `0x01EECC` keyon_first_passes |
| `0x0C3096` | u16 | 10 | same | [6278] >= **it** | `0x01E27A` |
| `0x0C3098` | u16 | 12 | same | [6288] >= **it** | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C309A` | u16 | 12 | same | [628A] >= **it** | `0x01EACA` |
| `0x0C309C` | u16 | 375 | same | [6268] >= **it**<br>[626A] >= **it** | `0x01DF06` throttle_zero_idle_trim |
| `0x0C309E` | u16 | 375 | same | [626C] >= **it** | `0x01DF06` throttle_zero_idle_trim |
| `0x0C30A0` | u16 | 375 | same | [6224] >= **it**<br>[6226] >= **it** | `0x01D540` plate_heat_correction |
| `0x0C30A2` | u16 | 172 | same | [6470] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30A4` | u16 | 11 | same | [6470] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30A6` | u16 | 5 | same | [6472] >= **it**<br>[6474] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30A8` | u16 | 88 | same | [6476] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30AA` | u16 | 60 | same | [6478] >= **it**<br>[647A] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30AC` | u16 | 125 | same | [67EC] >= **it** | `0x021416` pedal_zero_learn |
| `0x0C30AE` | u16 | 13 | same | [6534] >= **it** | `0x021416` pedal_zero_learn |
| `0x0C30B0` | u16 | 3 | same | [64F0] >= **it**<br>[64F0] = **it** | `0x0218F6`<br>`0x02121C` pedal_block_start |
| `0x0C30B2` | u16 | 313 | same | [2F80] >= **it** | `0x022292` sai_pressure_offsets |
| `0x0C30B4` | u16 | 32768 | same | argument r6 of 0x0BDD1C: **it** | `0x022636` supply_volts_mean |
| `0x0C30B6` | u16 | 250 | same | [65DC] > **it** | `0x022760` switch_block_update |
| `0x0C30B8` | u16 | 2500 | same | [65DE] = **it**<br>returns **it** | `0x022C84` wiper_hold_65D7 |
| `0x0C30BA` | u16 | 750 | same | [65E2] >= **it** | `0x022760` switch_block_update |
| `0x0C30BC` | u16 | 750 | same | [65E2] >= **it** | `0x022760` switch_block_update |
| `0x0C30BE` | u16 | 31 | same | [6828] >= **it** | `0x024024` gear_steady_update |
| `0x0C30C4` | u16 | 625 | same | [68BC] >= **it** | `0x024E7C` |
| `0x0C30C6` | u16 | 63 | same | [68C2] >= **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C30C8` | u16 | 625 | same | [68BE] >= **it** | `0x0250AA` |
| `0x0C30CA` | u16 | 188 | same | [68C0] >= **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C30CC` | u16 | 250 | same | [69E0] = **it**<br>returns **it** or ([69E0] + -1) or [69E0] | `0x0264A0` unused_request_hold |
| `0x0C30D0` | f32 | 0.130244 | same | [61FC] = (([63F8] + **it**) / 0.001653)<br>returns 0x003190() or (([63F8] + **it**) / 0.001653) | `0x01CF80` manifold_pressure_average |
| `0x0C30D4` | f32 | 0.001653 | same | [61FC] = (([63F8] + 0.130244) / **it**)<br>returns 0x003190() or (([63F8] + 0.130244) / **it**) | `0x01CF80` manifold_pressure_average |
| `0x0C30D8` | f32 | -15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30DC` | f32 | 15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30E0` | f32 | -15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30E4` | f32 | 15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30E8` | f32 | 10000 | same | [6624] > **it** | `0x01CF80` manifold_pressure_average |
| `0x0C30EC` | f32 | 11000 | same | [6624] > **it** | `0x01CF80` manifold_pressure_average |
| `0x0C30F0` | f32 | 0.0625 | same | [636C] = smooth([6370], [636C], **it**)<br>returns smooth([6370], [636C], **it**) | `0x01F97C` intake_air_cells |
| `0x0C30F4` | f32 | 0.125 | same | [6380] = smooth([637C], [6380], **it**) | `0x01FAFC` fuel_level_average |
| `0x0C30F8` | f32 | 0.45 | same | **it** > [43FC] | `0x01FD3A` rear_o2_high_count |
| `0x0C30FC` | f32 | 0.25 | same | [63A0] = smooth([43FC], [63A0], **it**)<br>returns smooth([43FC], [63A0], **it**) | `0x01FC90` rear_o2_active_latch |
| `0x0C3104` | f32 | 1 | same | [63C4] = min((([69F4] * **it**) + [63C0] * [63F0]), 475) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3108` | f32 | 0.5 | same | [63CC] = smooth([63C4], [63CC], **it**) | `0x020468` airflow_smooth_63CC_63D8 |
| `0x0C310C` | f32 | 1 | same | [63E4] = min(smooth([63DC], [63E4], **it**), [63EC]) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3110` | f32 | 0.0017 | same | [640C] = (([620C] * **it**) - 0.1013) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3114` | f32 | 0.1013 | same | [640C] = (([620C] * 0.0017) - **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3118` | f32 | 2.3 | same | [6410] = limit(([640C] / [6408]), 1 to **it**)<br>[6414] = limit(([6414] - 0.1), 1 to **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C311C` | f32 | 0.1 | same | [6414] = limit(([6414] - **it**), 1 to 2.3) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3120` | f32 | 1 | same | [63F8] = smooth([63DC], [63F8], **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3124` | f32 | 0.09 | same | smooth([63E8], [63F8], 0.09 or **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3128` | f32 | 0.09 | same | [63F8] = smooth([63E8], [63F8], **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C312C` | f32 | 0.001751 | same | [63F8] = max((([620C] * **it**) - 0.0834), 0) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3130` | f32 | 0.0834 | same | [63F8] = max((([620C] * 0.001751) - **it**), 0) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3134` | f32 | 0.125 | same | [6400] = smooth([63F8], [6400], **it**)<br>returns smooth([63F8], [6400], **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3138` | f32 | 70 | same | **it** > [6350] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C313C` | f32 | 4400 | same | **it** > [6624] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3140` | f32 | 30 | same | **it** > [62DC] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3144` | f32 | 50 | same | **it** > [65FC] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3148` | f32 | -4 | same | **it** > [62E4] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C314C` | f32 | 0 | same | **it** > [62E4] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3150` | f32 | 3000 | same | **it** > [6624] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3154` | f32 | 1.5 | same | **it** > [62DC] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3158` | f32 | 5000 | same | **it** > [6210] | `0x0205A4` |
| `0x0C315C` | f32 | 1 | same | [63D8] = smooth([63C4], [63D8], **it**)<br>returns smooth([63C4], [63D8], **it**) | `0x020468` airflow_smooth_63CC_63D8 |
| `0x0C3160` | f32 | 20 | same | **it** > [6458]<br>**it** > [645C] | `0x0209DC` tumble_valve_positions |
| `0x0C3164` | f32 | 80 | same | **it** > [6458]<br>**it** > [645C] | `0x0209DC` tumble_valve_positions |
| `0x0C3184` | f32 | 0.5 | same | [6540] = smooth(limit((1 + (-1 + [8DE4]) * table 0AAE8C), 0.75 to (1 + 1)), [6540], **it**) | `0x021A3C` |
| `0x0C3188` | f32 | 0.25 | same | [6544] = smooth(limit((1 + (-1 + [8DE4]) * table 0AAE8C), 0.75 to (1 + 1)), [6544], **it**) | `0x021A3C` |
| `0x0C318C` | f32 | 0.25 | same | [6548] = smooth(limit((1 + (-1 + [8DE4]) * table 0AAE8C), 0.75 to (1 + 1)), [6548], **it**) | `0x021A3C` |
| `0x0C3190` | f32 | 35 | same | [40C8] > **it** | `0x021B64` front_o2_hot_flags |
| `0x0C3194` | f32 | 40 | same | [40C8] > **it** | `0x021B64` front_o2_hot_flags |
| `0x0C3198` | f32 | 50 | same | **it** > [40C8] | `0x021B64` front_o2_hot_flags |
| `0x0C319C` | f32 | 0.99 | same | **it** > [77C8] | `0x021B64` front_o2_hot_flags |
| `0x0C31A0` | f32 | 1.01 | same | **it** > [77C8] | `0x021B64` front_o2_hot_flags |
| `0x0C31A4` | f32 | 0.0146 | same | ([77C8] - **it**) > [6540]<br>([77C8] + **it**) > [6540] | `0x021B64` front_o2_hot_flags |
| `0x0C31A8` | f32 | 255 | same | **it** > [6540] | `0x021B64` front_o2_hot_flags |
| `0x0C31AC` | f32 | 0 | same | **it** > [40C8] | `0x021B64` front_o2_hot_flags |
| `0x0C31B0` | f32 | 1.1 | same | **it** > [6540] | `0x021C68` front_lean_episode_6554 |
| `0x0C31B4` | f32 | 1.18 | same | **it** > [6540] | `0x021C68` front_lean_episode_6554 |
| `0x0C31B8` | f32 | 0.25 | same | [655C] = smooth([4108], [655C], **it**) | `0x021EF6` sai_pressure_low_high |
| `0x0C31BC` | f32 | 10000 | same | [6624] > **it** | `0x021FE0` air_pump_pressure_rise |
| `0x0C31C0` | f32 | 10000 | same | [6624] > **it** | `0x021FE0` air_pump_pressure_rise |
| `0x0C31C4` | f32 | -10 | same | **it** or -10 > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31C8` | f32 | 10 | same | **it** or 10 > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31CC` | f32 | -10 | same | -10 or **it** > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31D0` | f32 | 10 | same | 10 or **it** > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31D4` | f32 | 0.35 | same | [6570] = smooth([6568], [6568], **it**)<br>returns smooth([6568], [6568], **it**) or 0x003190() | `0x021FE0` air_pump_pressure_rise |
| `0x0C31D8` | f32 | 0.35 | same | [2200] = 760 or smooth([4108], [2200], **it**) or [2200]<br>[2208] = smooth([4108], [2208], **it**) or [2208]<br>[6568] = 760 or smooth([4108], [2200], **it**) or [2200] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31DC` | f32 | 400 | same | 0x0BEA6C() >= word(**it**)<br>[6580] = 760 or limit([6580], **it** to 800)<br>[2218] = word(760) or word(limit([6580], **it** to 800)) | `0x022292` sai_pressure_offsets |
| `0x0C31E0` | f32 | 800 | same | 0x0BEA6C() > word(**it**)<br>[6580] = 760 or limit([6580], 400 to **it**)<br>[2218] = word(760) or word(limit([6580], 400 to **it**)) | `0x022292` sai_pressure_offsets |
| `0x0C31E4` | f32 | 0.8 | same | **it** > ([44B4] / [8CE0]) | `0x023120` start_hold_release |
| `0x0C31E8` | f32 | 125 | same | [6628] = min(smooth([6624], [6628], 0.03125), ([6624] + **it**)) | `0x0232A6` copy_speed_4150_to_6624_and_lags |
| `0x0C31EC` | f32 | 0.03125 | same | [6628] = min(smooth([6624], [6628], **it**), ([6624] + 125)) | `0x0232A6` copy_speed_4150_to_6624_and_lags |
| `0x0C31F0` | f32 | 0.05 | same | [662C] = smooth([6624], [662C], **it**) | `0x0232A6` copy_speed_4150_to_6624_and_lags |
| `0x0C31F4` | f32 | 0.0313 | same | [6630] = smooth([6624], [6630], **it**) | `0x0232A6` copy_speed_4150_to_6624_and_lags |
| `0x0C31F8` | f32 | 0.018 | same | [6788] = smooth([64D8], [6788], **it**) | `0x0235F8` pedal_cell_lag_and_abs_deviation_678C |
| `0x0C31FC` | f32 | 1450 | same | **it** > [6624] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3200` | f32 | 1550 | same | **it** > [6624] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3204` | f32 | 4400 | same | **it** > [6624] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3208` | f32 | 4500 | same | **it** > [6624] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C320C` | f32 | 0.95 | same | **it** > [63E0] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3210` | f32 | 1 | same | **it** > [63E0] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3214` | f32 | 2.95 | same | **it** > [63E0] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3218` | f32 | 3 | same | **it** > [63E0] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C321C` | f32 | 20 | same | **it** > [65FC] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3220` | f32 | 17.8 | same | **it** > [678C] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3224` | f32 | 32.3 | same | **it** > [678C] | `0x02362C` speed_filter_mode_select_6790 |
| `0x0C3228` | f32 | 0.001 | same | **it** > ? | `0x023762` write_rec_679C_lag_or_offset |
| `0x0C322C` | f32 | 0.95 | same | [67A4] = ([679C] - [6624]) or ([67A4] * **it**) or 0 | `0x023762` write_rec_679C_lag_or_offset |
| `0x0C3230` | f32 | 0.3 | same | [679C] = smooth([6794], [679C], **it**) | `0x023762` write_rec_679C_lag_or_offset |
| `0x0C3234` | f32 | 100 | same | ([895C] + **it**) > [6624] | `0x023BA4` start_stumble_detect |
| `0x0C3238` | f32 | 0 | same | **it** > [6350] | `0x023BA4` start_stumble_detect |
| `0x0C323C` | f32 | 2 | same | **it** > [65FC] | `0x023BA4` start_stumble_detect |
| `0x0C3240` | f32 | 50 | same | ([67F8] - **it**) > [6624] | `0x023BA4` start_stumble_detect |
| `0x0C3244` | f32 | 200 | same | **it** > [620C] | `0x023BA4` start_stumble_detect |
| `0x0C3248` | f32 | 119 | same | **it** > [6354] | `0x023D60` start_rpm_sum_detect_off |
| `0x0C324C` | f32 | 120 | same | **it** > [6354] | `0x023D60` start_rpm_sum_detect_off |
| `0x0C3250` | f32 | 40 | same | **it** > [6350] | `0x024150` coldest_temp_since_start |
| `0x0C3254` | f32 | 5 | same | \|[6350] - [6364]\| > **it** | `0x024150` coldest_temp_since_start |
| `0x0C3258` | f32 | 2 | same | [682C] = min([682C], min(([2224] + **it**), min([6350], [6364])))<br>[6830] = min([6830], min(([222C] + **it**), min([6350], [6364])))<br>returns min([6830], min(([222C] + **it**), min([6350], [6364]))) | `0x024150` coldest_temp_since_start |
| `0x0C325C` | f32 | 40 | same | [2224] = **it**<br>[222C] = **it** | `0x0242DE` |
| `0x0C3260` | f32 | 50 | same | [2234] = **it** | `0x0242DE` |
| `0x0C3264` | f32 | 50 | same | **it** > [65FC] | `0x02423E` coldest_temp_keep |
| `0x0C3268` | f32 | 0.5 | same | [68D4] = smooth([68E0], [68D4], **it**) | `0x025660` sai_flow_model |
| `0x0C326C` | f32 | 188.16 | same | [68DC] = ([224C] / **it**) | `0x025660` sai_flow_model |
| `0x0C3270` | f32 | 0 | same | [224C] = limit(([68CC] / ([68EA] * 1 + 0)), **it** to 240) | `0x02538C` sai_pressure_rise_learn |
| `0x0C3274` | f32 | 240 | same | [224C] = limit(([68CC] / ([68EA] * 1 + 0)), 0 to **it**) | `0x02538C` sai_pressure_rise_learn |
| `0x0C3278` | f32 | 0 | same | [224C] = **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C327C` | f32 | 11000 | same | **it** > [6624] | `0x0252D4` sai_cut_recent_flag |
| `0x0C3280` | f32 | 10000 | same | **it** > [6624] | `0x0252D4` sai_cut_recent_flag |
| `0x0C3284` | f32 | 1 | same | **it** > [63C4] | `0x0252D4` sai_cut_recent_flag |
| `0x0C3288` | f32 | 0 | same | **it** > [63C4] | `0x0252D4` sai_cut_recent_flag |
| `0x0C328C` | f32 | 140 | same | [224C] > **it** | `0x025818` sai_learned_rise_check |
| `0x0C3290` | f32 | 10 | same | **it** > [65FC] | `0x0258DE` outside_air_driving_gate |
| `0x0C3294` | f32 | -30 | same | ([6354] - [2184]) > **it** | `0x025978` intake_heat_at_start |
| `0x0C3298` | f32 | -10 | same | ([6364] - [2268]) > **it** | `0x025978` intake_heat_at_start |
| `0x0C329C` | f32 | 0.05 | same | [690C] = smooth([6364], [690C], **it**) | `0x0259E0` intake_heat_soak |
| `0x0C32A0` | f32 | 85 | same | [6350] > **it** | `0x0259E0` intake_heat_soak |
| `0x0C32A4` | f32 | 10 | same | **it** > [65FC] | `0x0259E0` intake_heat_soak |
| `0x0C32A8` | f32 | 0 | same | [6910] > **it** | `0x0259E0` intake_heat_soak |
| `0x0C32AC` | f32 | 0 | same | **it** > [6910] | `0x0259E0` intake_heat_soak |
| `0x0C32B0` | f32 | 1 | same | [2260] = max(min(min(([2260] + **it** * [6910]), [6918]), 20), 0) | `0x0259E0` intake_heat_soak |
| `0x0C32B4` | f32 | 1 | same | ([2260] + **it** * [6910])<br>min(([2260] + 1 * [6910]) or ([2260] + **it** * [6910]), [6918]) | `0x0259E0` intake_heat_soak |
| `0x0C32B8` | f32 | 1 | same | [6918] = (([6364] - [682C]) * **it**) | `0x0259E0` intake_heat_soak |
| `0x0C32BC` | f32 | 20 | same | [2260] = max(min(min(([2260] + 1 * [6910]), [6918]), **it**), 0) | `0x0259E0` intake_heat_soak |
| `0x0C32C8` | f32 | 50 | same | [2270] = **it** | `0x025866` intake_heat_kept_defaults |
| `0x0C32CC` | f32 | 0.25 | same | [6308] = smooth([44B4], [6308], **it**)<br>returns smooth([44B4], [6308], **it**) | `0x01F3D8` |
| `0x0C32D0` | f32 | 7 | same | [62DC] = [62D4] or **it** | `0x01F4AE` plate_with_fault_substitute |
| `0x0C32D4` | f32 | 0.97 | same | [62DC] > ([8798] + **it**)<br>[62DC] > (([8798] + **it**) + 0.1221)<br>([8798] + **it**) > [62DC] | `0x01DAAE` tipin_g3_gate_6254 |
| `0x0C32D8` | f32 | 0.1221 | same | [62DC] > (([8798] + 0.97) + **it**)<br>(([8798] + 0.97) + **it**) > [62DC] | `0x01DAAE` tipin_g3_gate_6254 |
| `0x0C32DC` | f32 | 0.2442 | same | ([8798] + **it**) > [62DC]<br>(([8798] + **it**) + 0.1221) > [62DC] | `0x01F4E0` plate_percent_and_opening_above_idle_plate |
| `0x0C32E0` | f32 | 0.1221 | same | (([8798] + 0.2442) + **it**) > [62DC] | `0x01F4E0` plate_percent_and_opening_above_idle_plate |
| `0x0C32E4` | f32 | 70 | same | **it** > [62D4] | `0x01F6C0` plate_opened_since_start |
| `0x0C32E8` | f32 | 0.25 | same | [630C] = smooth([44B8], [630C], **it**)<br>returns smooth([44B8], [630C], **it**) | `0x01F3F6` plate_lag_step |
| `0x0C32EC` | f32 | 0.5 | same | [6300] = smooth([6228], [6300], **it**) | `0x01F416` throttle_lag_step |
| `0x0C32F0` | f32 | 0.5 | same | [6304] = smooth([622C], [6304], **it**)<br>returns smooth([622C], [6304], **it**) or 0x029AC0() | `0x01F416` throttle_lag_step |
| `0x0C32F4` | f32 | 16.534 | same | **it** > [62B0]<br>**it** > [6228] | `0x01EFAA` sample_history_and_means<br>`0x01F08A` keyoff_rest_mean |
| `0x0C32F8` | f32 | 27.466 | same | [62B0] > **it**<br>[6228] > **it** | `0x01EFAA` sample_history_and_means<br>`0x01F08A` keyoff_rest_mean |
| `0x0C32FC` | f32 | 0.2441 | same | **it** > \|[62B0] - ?\| | `0x01EFAA` sample_history_and_means |
| `0x0C3300` | f32 | 16.534 | same | [2150] = limit([6298], **it** to 27.466)<br>[2160] = limit(..., 10.88 to 33.12)<br>[2158] = limit([62A0], **it** to 27.466) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3304` | f32 | 27.466 | same | [2150] = limit([6298], 16.534 to **it**)<br>[2160] = limit(..., 10.88 to 33.12)<br>[2158] = limit([62A0], 16.534 to **it**) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3308` | f32 | 10.88 | same | [2160] = limit(..., **it** to 33.12)<br>[2168] = limit(..., **it** to 33.12) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C330C` | f32 | 33.12 | same | [2160] = limit(..., 10.88 to **it**)<br>[2168] = limit(..., 10.88 to **it**) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3310` | f32 | 125 | same | [2160] = limit(..., 10.88 to 33.12)<br>[2168] = limit(..., 10.88 to 33.12) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3314` | f32 | 125 | same | [2160] = limit(..., 10.88 to 33.12)<br>[2168] = limit(..., 10.88 to 33.12) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3318` | f32 | 22 | same | [2150] = **it**<br>[2158] = **it** | `0x01EC2A` keyon_sample_cells_reset<br>`0x01EC58` keyoff_sample_cells_reset |
| `0x0C331C` | f32 | 22 | same | [2160] = **it**<br>[2168] = **it** | `0x01EC2A` keyon_sample_cells_reset<br>`0x01EC58` keyoff_sample_cells_reset |
| `0x0C3320` | f32 | 0.5 | same | [6270] = smooth([6228], [6270], **it**)<br>[6274] = smooth([622C], [6274], **it**) | `0x01E27A` |
| `0x0C3324` | f32 | 0 | same | **it** > ([6270] - ?)<br>**it** > -([6270] - ?)<br>**it** > ([6274] - ?) | `0x01E360` throttle_stop_learn_store |
| `0x0C3328` | f32 | 0 | same | **it** > \|[6270] - ?\|<br>**it** > \|[6274] - ?\| | `0x01E360` throttle_stop_learn_store |
| `0x0C332C` | f32 | 0.887 | same | **it** > \|[2150] - [6270]\| | `0x01E360` throttle_stop_learn_store |
| `0x0C3330` | f32 | 20.645 | same | a cell = limit([6270], 9.355 to **it**)<br>a cell = limit((? + (([6270] - ?) / 4)), 9.355 to **it**)<br>a cell = limit([6274], 9.355 to **it**) | `0x01E360` throttle_stop_learn_store |
| `0x0C3334` | f32 | 9.355 | same | a cell = limit([6270], **it** to 20.645)<br>a cell = limit((? + (([6270] - ?) / 4)), **it** to 20.645)<br>a cell = limit([6274], **it** to 20.645) | `0x01E360` throttle_stop_learn_store |
| `0x0C3338` | f32 | 4 | same | a cell = limit((? + (([6270] - ?) / **it**)), 9.355 to 20.645) | `0x01E360` throttle_stop_learn_store |
| `0x0C333C` | f32 | 10.384 | same | [20F4] = **it**<br>[6264] = ?<br>[20FC] = **it** | `0x01DC28` kept_records_20F4_20FC_default |
| `0x0C3340` | f32 | 95 | same | -**it** > [8D4C]<br>**it** > [8D4C] | `0x01E816` |
| `0x0C3344` | f32 | 0.1831 | same | **it** > \|[6300] - [628C]\|<br>**it** > \|[6304] - [6290]\| | `0x01E816` |
| `0x0C3348` | f32 | 9.232 | same | **it** > [842C] | `0x01E816` |
| `0x0C334C` | f32 | 19.616 | same | **it** > [44B4] | `0x01E816` |
| `0x0C3350` | f32 | 78.3075 | same | [842C] > **it** | `0x01E816` |
| `0x0C3354` | f32 | 97.9235 | same | [44B4] > **it** | `0x01E816` |
| `0x0C3358` | f32 | 1.286 | same | ([6300] - **it**) > [8CE0] | `0x01E816` |
| `0x0C335C` | f32 | 0.381 | same | ([6300] + **it**) > ([842C] + [20F4])<br>([6304] + **it**) > ([842C] + [20FC]) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3360` | f32 | 0.061 | same | [2140] = limit(((([6300] - [20F4]) + **it**) + [2140]), 0 to 2.5)<br>[2148] = limit(((([6304] - [20FC]) + **it**) + [2148]), 0 to 2.5) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3364` | f32 | 0 | same | [2140] = limit(((([6300] - [20F4]) + 0.061) + [2140]), **it** to 2.5) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3368` | f32 | 2.5 | same | [2140] = limit(((([6300] - [20F4]) + 0.061) + [2140]), 0 to **it**) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C336C` | f32 | 0 | same | [2148] = limit(((([6304] - [20FC]) + 0.061) + [2148]), **it** to 2.5) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3370` | f32 | 2.5 | same | [2148] = limit(((([6304] - [20FC]) + 0.061) + [2148]), 0 to **it**) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3374` | f32 | 7.6925 | same | ([2138] - **it**)<br>max(([2138] - **it**), 97.9235)<br>max(([6300] - 1.286), max(([2138] - **it**), 97.9235)) | `0x01EACA` |
| `0x0C3378` | f32 | 97.9235 | same | max(([2138] - 7.6925), **it**)<br>max(([6300] - 1.286), max(([2138] - 7.6925), **it**))<br>(max(([6300] - 1.286), max(([2138] - 7.6925), **it**)) + 0.076925) | `0x01EACA` |
| `0x0C337C` | f32 | 1.286 | same | max(([6300] - **it**), max(([2138] - 7.6925), 97.9235))<br>([6300] - **it**)<br>(max(([6300] - **it**), max(([2138] - 7.6925), 97.9235)) + 0.076925) | `0x01EACA` |
| `0x0C3380` | f32 | 0.076925 | same | (? + **it**)<br>min((max(([6300] - 1.286), max(([2138] - 7.6925), 97.9235)) + **it**), 105.616) | `0x01EACA` |
| `0x0C3384` | f32 | 105.616 | same | [2138] = **it** | `0x01E77C` kept_record_2138_default |
| `0x0C3388` | f32 | -0.5 | same | [625C] = limit((([2150] - [2158]) * 1), **it** to 0.5)<br>[6260] = limit((([2160] - [2168]) * 1), **it** to 0.5) | `0x01DC9E` records_20F4_20FC_update |
| `0x0C338C` | f32 | 0.5 | same | [625C] = limit((([2150] - [2158]) * 1), -0.5 to **it**)<br>[6260] = limit((([2160] - [2168]) * 1), -0.5 to **it**) | `0x01DC9E` records_20F4_20FC_update |
| `0x0C3390` | f32 | 1 | same | [625C] = limit((([2150] - [2158]) * **it**), -0.5 to 0.5)<br>[6260] = limit((([2160] - [2168]) * **it**), -0.5 to 0.5) | `0x01DC9E` records_20F4_20FC_update |
| `0x0C3394` | f32 | 9.355 | same | [20F4] = 10.384 or limit(10.384, **it** to 20.645)<br>[20FC] = 10.384 or limit(10.384, **it** to 20.645) | `0x01DC9E` records_20F4_20FC_update |
| `0x0C3398` | f32 | 20.645 | same | [20F4] = 10.384 or limit(10.384, 9.355 to **it**)<br>[20FC] = 10.384 or limit(10.384, 9.355 to **it**) | `0x01DC9E` records_20F4_20FC_update |
| `0x0C339C` | f32 | 0 | same | **it** > \|[8D4C] - 0\| | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33A0` | f32 | -0.03 | same | [2104] = limit(([2104] - **it**), -0.5 to 0.5) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33A4` | f32 | -0.03 | same | [2104] = limit(([2104] + **it**), -0.5 to 0.5) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33A8` | f32 | -0.5 | same | [2104] = limit(([2104] - -0.03), **it** to 0.5)<br>[2104] = limit(([2104] + -0.03), **it** to 0.5) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33AC` | f32 | 0.5 | same | [2104] = limit(([2104] - -0.03), -0.5 to **it**)<br>[2104] = limit(([2104] + -0.03), -0.5 to **it**) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33B0` | f32 | 200 | same | **it** > [6350] | `0x01D540` plate_heat_correction |
| `0x0C33B4` | f32 | 0 | same | **it** > \|[8B30] - 0\| | `0x01D540` plate_heat_correction |
| `0x0C33B8` | f32 | 1 | same | **it** > \|(([8B30] + [8998]) + [8A14]) - 0\| | `0x01D540` plate_heat_correction |
| `0x0C33BC` | f32 | 0.01 | same | [20EC] = limit(([20EC] + **it**), -0.875 to 0.875) | `0x01D540` plate_heat_correction |
| `0x0C33C0` | f32 | 0.875 | same | [20EC] = limit(([20EC] + 0.01), -**it** to **it**) | `0x01D540` plate_heat_correction |
| `0x0C33C4` | f32 | 8.5 | same | **it** > [4130] | `0x0207D4` |
| `0x0C33C8` | f32 | 9 | same | **it** > [4130] | `0x0207D4` |
| `0x0C33CC` | f32 | 10 | same | **it** > [4130] | `0x0209DC` tumble_valve_positions |
| `0x0C33D0` | f32 | 39.9 | same | near(..., 0, +-0.00190735) = 0<br>[6458] = max(((([44A8] - min((max(([21AC] - [6484]), [44A8]) + 0.7799), **it**)) / ...) * 100), 0)<br>[645C] = max(((([44AC] - min((max(([21B4] - [6484]), [44AC]) + 0.7799), **it**)) / ...) * 100), 0) | `0x0209DC` tumble_valve_positions |
| `0x0C33D4` | f32 | 0.7799 | same | near(..., 0, +-0.00190735) = 0<br>[6458] = max(((([44A8] - min((max(([21AC] - [6484]), [44A8]) + **it**), 39.9)) / ...) * 100), 0)<br>[645C] = max(((([44AC] - min((max(([21B4] - [6484]), [44AC]) + **it**), 39.9)) / ...) * 100), 0) | `0x0209DC` tumble_valve_positions |
| `0x0C33D8` | f32 | 1.7 | same | [21AC] = min(([21AC] + **it**), 39.9) or [21AC]<br>[21B4] = min(([21B4] + **it**), 39.9) or [21B4] | `0x020E6A` tumble_valve_ends_relax |
| `0x0C33DC` | f32 | 88.6 | same | near(..., 0, +-0.00190735) = 0<br>[6458] = max(((([44A8] - min((max(([21AC] - [6484]), [44A8]) + 0.7799), 39.9)) / ...) * 100), 0)<br>[645C] = max(((([44AC] - min((max(([21B4] - [6484]), [44AC]) + 0.7799), 39.9)) / ...) * 100), 0) | `0x0209DC` tumble_valve_positions |
| `0x0C33E0` | f32 | 9.2 | same | [21BC] = max(([21BC] - **it**), 88.6) or [21BC]<br>[21C4] = max(([21C4] - **it**), 88.6) or [21C4] | `0x020E6A` tumble_valve_ends_relax |
| `0x0C33E4` | f32 | 0.25 | same | [6490] = smooth([4118], [6490], **it**) | `0x021338` pedal_sensor_smoothing |
| `0x0C33E8` | f32 | 0.25 | same | [6494] = smooth([64C4], [6494], **it**) | `0x021338` pedal_sensor_smoothing |
| `0x0C33EC` | f32 | -0.002 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33F0` | f32 | 0.002 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33F4` | f32 | -0.2 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33F8` | f32 | 0.25 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33FC` | f32 | 10 | same | **it** > [4130] | `0x021416` pedal_zero_learn |
| `0x0C3400` | f32 | 28 | same | **it** > [65FC] | `0x021416` pedal_zero_learn |
| `0x0C3404` | f32 | 30 | same | **it** > [65FC] | `0x021416` pedal_zero_learn |
| `0x0C3408` | f32 | 0.04 | same | \|[64C0] - [6530]\| > **it** | `0x021416` pedal_zero_learn |
| `0x0C340C` | f32 | 5.795 | same | [6490] > **it**<br>[21D4] = **it**<br>[6514] = ? | `0x021416` pedal_zero_learn<br>`0x021150` pedal_zeros_reset |
| `0x0C3410` | f32 | 6.535 | same | [21DC] = **it**<br>[21DC] = **it** or [21DC] or min(([21DC] + 0.0322), 6.535) | `0x021150` pedal_zeros_reset<br>`0x021416` pedal_zero_learn |
| `0x0C3414` | f32 | 6.535 | same | [21E4] = **it**<br>[21EC] = **it**<br>[21DC] = 6.535 or [21DC] or min(([21DC] + 0.0322), **it**) | `0x021150` pedal_zeros_reset<br>`0x021416` pedal_zero_learn |
| `0x0C3418` | f32 | 0.0322 | same | [21D4] = 5.795 or [21D4] or min(([21D4] + **it**), 5.795)<br>[21DC] = 6.535 or [21DC] or min(([21DC] + **it**), 6.535)<br>[21E4] = 6.535 or [21E4] or ([21E4] + **it**) | `0x021416` pedal_zero_learn |
| `0x0C341C` | f32 | 0.0322 | same | **it** > (max([6490], max(([21D4] - 0.0645), 5.63)) - [6490])<br>**it** > (max([6494], max(([21DC] - 0.0645), 6.24)) - [6494])<br>**it** > (max([6490], max(([21D4] - 0.0645), 5.63)) - 5.63) | `0x021416` pedal_zero_learn |
| `0x0C3420` | f32 | 0.0645 | same | 0.0322 > (max([6490], max(([21D4] - **it**), 5.63)) - [6490])<br>0.0322 > (max([6494], max(([21DC] - **it**), 6.24)) - [6494])<br>0.0322 > (max([6490], max(([21D4] - **it**), 5.63)) - 5.63) | `0x021416` pedal_zero_learn |
| `0x0C3424` | f32 | 3.379 | same | max(([21D4] - 0.0645), **it**)<br>max([6490], max(([21D4] - 0.0645), **it**)) | `0x021416` pedal_zero_learn |
| `0x0C3428` | f32 | 2.574 | same | max(([21DC] - 0.0645), **it**)<br>max([6494], max(([21DC] - 0.0645), **it**)) | `0x021416` pedal_zero_learn |
| `0x0C342C` | f32 | 5.63 | same | 0.0322 > (max([6490], max(([21D4] - 0.0645), **it**)) - [6490])<br>0.0322 > (max([6490], max(([21D4] - 0.0645), **it**)) - **it**) | `0x021416` pedal_zero_learn |
| `0x0C3430` | f32 | 6.24 | same | 0.0322 > (max([6494], max(([21DC] - 0.0645), **it**)) - [6494])<br>0.0322 > (max([6494], max(([21DC] - 0.0645), **it**)) - **it**) | `0x021416` pedal_zero_learn |
| `0x0C3434` | f32 | 0.25 | same | smooth(min([6494], [21EC]), [21F4], **it**)<br>min(min([6494], [21EC]), smooth(min([6494], [21EC]), [21F4], **it**)) | `0x021416` pedal_zero_learn |
| `0x0C3438` | f32 | 0.125 | same | [64C8] = smooth([64A0], [64C8], **it**) | `0x0217E6` pedal_dead_travel |
| `0x0C343C` | f32 | 0.01 | same | [64CC] = ([64D4] + **it** * 0.00014) | `0x0217E6` pedal_dead_travel |
| `0x0C3440` | f32 | 0.84 | same | [64C8] = (**it** - 0.56)<br>[64CC] = **it**<br>[64D0] = **it** | `0x02121C` pedal_block_start |
| `0x0C3444` | f32 | 0.001 | same | **it** or 0.001 > [64D8] | `0x0218F6` |
| `0x0C3448` | f32 | 0.001 | same | 0.001 or **it** > [64D8] | `0x0218F6` |
| `0x0C344C` | f32 | 0.252 | same | **it** or 0.252 > [64D8] | `0x0218F6` |
| `0x0C3450` | f32 | 0.252 | same | 0.252 or **it** > [64D8] | `0x0218F6` |
| `0x0C3454` | f32 | 90 | same | **it** > [64D8] | `0x0219B2` |
| `0x0C3458` | f32 | 0.56 | same | **it** > [64A0] | `0x0219C8` |
| `0x0C345C` | f32 | 0.568 | same | **it** > [64A0] | `0x0219C8` |
| `0x0C3460` | f32 | 58 | same | **it** > \|[6578] - [657C]\| | `0x022230` |
| `0x0C3464` | f32 | 0.004 | same | [2210] = limit(smooth([4108], [2210], **it**), 400 to 800)<br>smooth([4108], [2210], **it**)<br>limit(smooth([4108], [2210], **it**), 400 to 800) | `0x0224DA` sai_pressure_offsets_stopped<br>`0x022292` sai_pressure_offsets |
| `0x0C3468` | f32 | 400 | same | [2210] = 760 or limit([2210], **it** to 800)<br>[2210] = limit(smooth([4108], [2210], 0.004), **it** to 800) | `0x022292` sai_pressure_offsets<br>`0x0224DA` sai_pressure_offsets_stopped |
| `0x0C346C` | f32 | 800 | same | [2210] = 760 or limit([2210], 400 to **it**)<br>[2210] = limit(smooth([4108], [2210], 0.004), 400 to **it**) | `0x022292` sai_pressure_offsets<br>`0x0224DA` sai_pressure_offsets_stopped |
| `0x0C3470` | f32 | 7 | same | **it** > [4130]<br>[4130] > **it** | `0x022230`<br>`0x022292` sai_pressure_offsets |
| `0x0C34B0` | f32 | 1 | same | [6928] = smooth([5FA8], [6928], **it**)<br>[692C] = smooth([5FA4], [692C], **it**)<br>[6930] = smooth([5FB0], [6930], **it**) | `0x025F76` wheel_speeds_filter |
| `0x0C34B4` | f32 | 20 | same | **it** > [6928]<br>**it** > [692C] | `0x025FEC` hard_stop_trigger |
| `0x0C34B8` | f32 | 10 | same | **it** > ([6938] - [6928])<br>**it** > ([693C] - [692C]) | `0x025FEC` hard_stop_trigger |
| `0x0C34BC` | f32 | 20 | same | **it** > [6930]<br>**it** > [6934] | `0x025FEC` hard_stop_trigger |
| `0x0C34C0` | f32 | 10 | same | **it** > ([6940] - [6930])<br>**it** > ([6944] - [6934]) | `0x025FEC` hard_stop_trigger |
| `0x0C34C4` | f32 | 40 | same | **it** > [65FC] | `0x025FEC` hard_stop_trigger |
| `0x0C34C8` | f32 | 70 | same | [6350] > **it** | `0x026650` |
| `0x0C34CC` | f32 | 60 | same | [6350] > **it** | `0x026650` |
| `0x0C34D0` | f32 | 70 | same | [6350] > **it** | `0x026698` clear_69E6_69E7 |
| `0x0C34D4` | f32 | 60 | same | [6350] > **it** | `0x026698` clear_69E6_69E7 |
| `0x0C34D8` | f32 | 200 | same | [6350] > **it** | `0x0266E0` purge_warmup_latch |
| `0x0C34E4` | f32 | 570 | same | [2240] = 760 or limit([42FC], **it** to 770) | `0x024DE8` atm_estimate_update |
| `0x0C34E8` | f32 | 770 | same | [2240] = 760 or limit([42FC], 570 to **it**) | `0x024DE8` atm_estimate_update |
| `0x0C34EC` | f32 | 2.5 | same | ([2240] + **it**) | `0x024DE8` atm_estimate_update |
| `0x0C34F0` | f32 | -30 | same | [6350] > **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C34F4` | f32 | 1000 | same | [6624] > **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C34F8` | f32 | 6500 | same | **it** > [6624] | `0x024EE8` atm_estimate_wide_open |
| `0x0C34FC` | f32 | 50 | same | ([2240] - ([620C] + [68A4])) > **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C3500` | f32 | 200 | same | **it** > [68B0] | `0x024F9C` |
| `0x0C3504` | f32 | 733 | same | [2240] > **it** | `0x0250AA` |
| `0x0C3508` | f32 | 5 | same | **it** > [65FC] | `0x0250FC` atm_estimate_coasting |
| `0x0C350C` | f32 | 80 | same | [65FC] > **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C3510` | f32 | 0 | same | [65FC] > **it** | `0x026410` unused_block_conditions |
| `0x0C3514` | f32 | 200 | same | **it** > [6350] | `0x026410` unused_block_conditions |
| `0x0C3518` | f32 | 0 | same | [69CC] > **it** | `0x026410` unused_block_conditions |
| `0x0C351C` | f32 | -100 | same | [6350] > **it** | `0x026410` unused_block_conditions |
| `0x0C3524` | f32 | 0 | same | **it** > [63C4] | `0x026512` airflow_counter_unused |
| `0x0C3528` | f32 | 0 | same | **it** > [63C4] | `0x026512` airflow_counter_unused |
| `0x0C352C` | f32 | 0 | same | **it** > [4150] | `0x026470` unused_request_clear |
| `0x0C41D0` | u8 | 4 | same | [6A4A] >= **it** | `0x027586` purge_step5_slow_open |
| `0x0C41D1` | u8 | 0 | same | [6A46] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41D2` | u8 | 0 | same | **it** = 0 | `0x0268AE` purge_permission_bit7 |
| `0x0C41D3` | u8 | 7 | same | [6A47] > **it** | `0x02760C` purge_closed_loop_bit |
| `0x0C41D4` | u8 | 24 | same | [6A26] = 24 or **it** or 24 or 24 or 24 or 12 or 2 or 2<br>returns 24 or **it** or 24 or 24 | `0x026E4C` purge_step_period |
| `0x0C41D5` | u8 | 24 | same | [6A26] = 24 or 24 or **it** or 24 or 24 or 12 or 2 or 2<br>returns 24 or 24 or **it** or 24 | `0x026E4C` purge_step_period |
| `0x0C41D6` | u8 | 24 | same | [6A26] = 24 or 24 or 24 or 24 or **it** or 12 or 2 or 2 | `0x026E4C` purge_step_period |
| `0x0C41D7` | u8 | 12 | same | [6A26] = 24 or 24 or 24 or 24 or 24 or **it** or 2 or 2 | `0x026E4C` purge_step_period |
| `0x0C41D8` | u8 | 2 | same | [6A26] = 24 or 24 or 24 or 24 or 24 or 12 or **it** or 2 | `0x026E4C` purge_step_period |
| `0x0C41DA` | u8 | 24 | same | [6A26] = 24 or 24 or 24 or **it** or 24 or 12 or 2 or 2<br>returns 24 or 24 or 24 or **it** | `0x026E4C` purge_step_period |
| `0x0C41DB` | u8 | 2 | same | [6A26] = 24 or 24 or 24 or 24 or 24 or 12 or 2 or **it** | `0x026E4C` purge_step_period |
| `0x0C41DC` | u8 | 24 | same | [6A26] = **it** or 24 or 24 or 24 or 24 or 12 or 2 or 2<br>returns **it** or 24 or 24 or 24 | `0x026E4C` purge_step_period |
| `0x0C41E0` | u16 | 0 | same | [67EA] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E2` | u16 | 0 | same | [67EA] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E4` | u16 | 94 | same | [6A40] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E6` | u16 | 94 | same | [6A42] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E8` | u16 | 0 | same | [6A22] >= **it** | `0x026E4C` purge_step_period |
| `0x0C41EA` | u16 | 49 | same | [6A20] = **it** | `0x026E10` |
| `0x0C41EC` | u16 | 49 | same | [6A20] = **it** | `0x026E10` |
| `0x0C41EE` | u16 | 94 | same | [6A24] >= **it** | `0x027750` vapour_open_passes_verdict |
| `0x0C41F0` | f32 | 0 | same | [69F0] = **it** | `0x027478` purge_step2_fixed |
| `0x0C41F4` | f32 | 0.0078 | same | [69F0] = min(([69F0] + **it**), 0.5)<br>returns min(([69F0] + **it**), 0.5) | `0x027586` purge_step5_slow_open |
| `0x0C41F8` | f32 | 0.5 | same | [69F0] = min(([69F0] + 0.0078), **it**)<br>returns min(([69F0] + 0.0078), **it**) | `0x027586` purge_step5_slow_open |
| `0x0C41FC` | f32 | 0 | same | [6A3C] = max([6898], **it**) | `0x027538` vapour_valve_closed_loop |
| `0x0C4200` | f32 | -40 | same | **it** > [6350] | `0x0268AE` purge_permission_bit7 |
| `0x0C4204` | f32 | 120 | same | **it** > [6354] | `0x0268AE` purge_permission_bit7 |
| `0x0C4208` | f32 | 1000 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C420C` | f32 | 0.2 | same | **it** > [63C4] | `0x0268AE` purge_permission_bit7 |
| `0x0C4210` | f32 | 1000 | same | **it** > [6898] | `0x0268AE` purge_permission_bit7 |
| `0x0C4214` | f32 | 55 | same | **it** > [6364] | `0x0268AE` purge_permission_bit7 |
| `0x0C4220` | f32 | 0 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C4224` | f32 | 0 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C4228` | f32 | 10000 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C422C` | f32 | 11000 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C4230` | f32 | 105 | same | **it** > [64D8] | `0x0268AE` purge_permission_bit7 |
| `0x0C4234` | f32 | 110 | same | **it** > [64D8] | `0x0268AE` purge_permission_bit7 |
| `0x0C4238` | f32 | 10 | same | (table 0AB1A4 - **it**) > ([6898] - [620C])<br>returns table 0AB1A4 or (table 0AB1A4 - **it**) | `0x026842` purge_vacuum_flags |
| `0x0C423C` | f32 | 0 | same | (0 - **it**) > [65FC] | `0x0268AE` purge_permission_bit7 |
| `0x0C4240` | f32 | 0 | same | **it** > [65FC]<br>(**it** - 0) > [65FC] | `0x0268AE` purge_permission_bit7 |
| `0x0C4244` | f32 | 440 | same | ([6898] - [620C]) > **it** | `0x026842` purge_vacuum_flags |
| `0x0C4248` | f32 | 450 | same | ([6898] - [620C]) > **it** | `0x026842` purge_vacuum_flags |
| `0x0C4254` | f32 | 0.8 | same | **it** > [7D5C] | `0x027132` step_69FC_capped |
| `0x0C4258` | f32 | 0.94999 | same | **it** > [7D60] | `0x027132` step_69FC_capped |
| `0x0C425C` | f32 | 1.05 | same | **it** > [7D60] | `0x027132` step_69FC_capped |
| `0x0C4260` | f32 | 1.3 | same | **it** > [7D60] | `0x027132` step_69FC_capped |
| `0x0C426C` | f32 | 40 | same | **it** > [682C] | `0x026E4C` purge_step_period |
| `0x0C4270` | f32 | 35 | same | **it** > [6354] | `0x026E10` |
| `0x0C4274` | f32 | 0.01 | same | [6A14] = **it** | `0x026E30` |
| `0x0C4278` | f32 | 0.01 | same | [6A14] = **it** | `0x026E30` |
| `0x0C427C` | f32 | 0 | same | **it** > ? | `0x02782C` cap_6A04_from_afl_and_7D68 |
| `0x0C4280` | f32 | 4e-06 | same | **it** > ? | `0x02782C` cap_6A04_from_afl_and_7D68 |
| `0x0C4284` | f32 | -40 | same | **it** > [6364] | `0x026FA8` afl_limit_inputs_6A30 |
| `0x0C4288` | f32 | -39 | same | **it** > [6364] | `0x026FA8` afl_limit_inputs_6A30 |
| `0x0C428C` | f32 | 0 | same | **it** > [7D68] | `0x027750` vapour_open_passes_verdict |
| `0x0C4290` | f32 | -50 | same | ([6898] - [620C]) > **it** | `0x027AB8` boost_side_valve_output |
| `0x0C4294` | f32 | -50 | same | ([6898] - [620C]) > **it** | `0x027AB8` boost_side_valve_output |
| `0x0C472C` | u8 | 3 | same | [6C58] >= **it**<br>[721C] >= **it** | `0x02C7C0` misfire_save_write_cells<br>`0x02DC7E` permanent_codes_write_chip |
| `0x0C473D` | u8 | 4 | same | [6AE0] >= **it** | `0x02A04A` throttle_cutoff_test_start |
| `0x0C473E` | u8 | 2 | same | [6ACB] >= **it** | `0x02A1BC` ecu_test_ten_steps |
| `0x0C473F` | u8 | 95 | same | [6AC8] >= (? - 2) | `0x02A1BC` ecu_test_ten_steps |
| `0x0C4740` | u8 | 4 | same | argument r7 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C4741` | u8 | 8 | same | argument r7 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C4742` | u8 | 4 | same | argument r7 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C4743` | u8 | 4 | same | argument r6 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C47BC` | u8 | 0 | same | **it** = 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C47D8` | u16 | 3 | same | [6ABA] >= **it** | `0x029C5A` p2101_test_enable |
| `0x0C47DA` | u16 | 32 | same | [6AB6] >= **it** | `0x029CBA` p2101_count |
| `0x0C47DC` | u16 | 125 | same | [6AB8] >= **it** | `0x029CBA` p2101_count |
| `0x0C483C` | u16 | 25 | same | [6AC4] >= **it** | `0x029EFE` ecu_test_second_chip_counter |
| `0x0C483E` | u16 | 250 | same | [6AC6] >= **it** | `0x029EFE` ecu_test_second_chip_counter |
| `0x0C4840` | u16 | 3 | same | [6ADC] >= **it** | `0x02A0C0` ecu_test_throttle_cutoff |
| `0x0C4842` | u16 | 10 | same | [6ADE] >= **it** | `0x02A0C0` ecu_test_throttle_cutoff |
| `0x0C4844` | u16 | 38 | same | [6AC8] >= **it** | `0x02A1BC` ecu_test_ten_steps |
| `0x0C4846` | u16 | 2 | same | [6AC8] >= (? - **it**) | `0x02A1BC` ecu_test_ten_steps |
| `0x0C4848` | u16 | 25 | same | [6A8C] >= **it** | `0x027D86` adc_reference_level_test |
| `0x0C484A` | u16 | 250 | same | [6A8E] >= **it** | `0x027D86` adc_reference_level_test |
| `0x0C484C` | u16 | 25 | same | [6A90] >= **it** | `0x027E34` adc_reference_steady_test |
| `0x0C484E` | u16 | 25 | same | [6A94] >= **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4850` | u16 | 25 | same | [6A92] >= **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4852` | u16 | 6 | same | [6C40] >= **it** | `0x02BF54` second_chip_fault_count |
| `0x0C4854` | u16 | 250 | same | [6C42] >= **it** | `0x02BF54` second_chip_fault_count |
| `0x0C4884` | u16 | 186 | same | [67EE] > **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4886` | u16 | 234 | same | (**it** * 512) > [6B24] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4888` | u16 | 29 | same | (**it** * 512) > [6B20] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C488A` | u16 | 117 | same | (**it** * 512) > [6B2C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C488C` | u16 | 234 | same | (**it** * 512) > [6B28] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C488E` | u16 | 49 | same | [6B5C] > (**it** * 512) | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4890` | u16 | 234 | same | [6B58] > (**it** * 512) | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4892` | u16 | 176 | same | [6B54] > (**it** * 512) | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4A56` | u16 | 1875 | same | [67EC] >= **it** | `0x02B2D0` cold_start_condition_6BE4 |
| `0x0C4A58` | u16 | 1 | same | 0 > (**it** + 0.5)<br>? > (**it** + 0.5)<br>0 or ((**it** + 0.5) - (? + ?)) or (**it** + 0.5) >= 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C4A5A` | u16 | 94 | same | 0 > (**it** + 0.5)<br>? > (**it** + 0.5)<br>0 or ((**it** + 0.5) - (? + ?)) or (**it** + 0.5) >= 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C4A5E` | u16 | 0 | same | 0 > (**it** + 0.5)<br>? > (**it** + 0.5)<br>0 or ((**it** + 0.5) - (? + ?)) or (**it** + 0.5) >= 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C4A60` | u16 | 250 | same | [67EC] >= **it** | `0x02B334` cold_start_monitor_enables |
| `0x0C4A62` | u16 | 63 | same | **it** >= [67EC] | `0x02B68E` p050e_input_filters |
| `0x0C4A64` | u16 | 1875 | same | [67EC] >= **it** | `0x02B68E` p050e_input_filters |
| `0x0C4A66` | u16 | 1750 | same | [67EC] >= **it** | `0x02B7C0` p050e_heat_check |
| `0x0C4A68` | u16 | 125 | same | [6BC8] > (**it** * 32) | `0x02B7C0` p050e_heat_check |
| `0x0C4A6A` | u16 | 156 | same | [6BD8] > (**it** * 32) | `0x02B940` p050a_idle_check |
| `0x0C4A6C` | u16 | 156 | same | [6BD0] > (**it** * 32) | `0x02B940` p050a_idle_check |
| `0x0C4A6E` | u16 | 156 | same | [6BD4] > (**it** * 32) | `0x02B940` p050a_idle_check |
| `0x0C4A70` | u16 | 156 | same | [6BE0] > (**it** * 32)<br>? = 0 | `0x02BB10` timing_vs_reference_monitor |
| `0x0C4A72` | u16 | 156 | same | [6BDC] > (**it** * 32) | `0x02BB10` timing_vs_reference_monitor |
| `0x0C4DDC` | f32 | 2 | same | **it** > ([6228] - [6AC0]) | `0x02A0C0` ecu_test_throttle_cutoff |
| `0x0C4DE0` | f32 | 2 | same | **it** > \|[6228] - [6AD8]\| | `0x02A04A` throttle_cutoff_test_start |
| `0x0C4DE4` | f32 | 2.6247 | same | \|[8DE8] - **it**\| > 0.078125<br>(**it** - 0.078125) > [6A80]<br>[6A7C] > (**it** + 0.078125) | `0x027D86` adc_reference_level_test<br>`0x027E34` adc_reference_steady_test |
| `0x0C4DE8` | f32 | 0.078125 | same | \|[8DE8] - 2.6247\| > **it**<br>(2.6247 - **it**) > [6A80]<br>[6A7C] > (2.6247 + **it**) | `0x027D86` adc_reference_level_test<br>`0x027E34` adc_reference_steady_test |
| `0x0C4DEC` | f32 | 0.0146484 | same | \|[6A64] - [6A88]\| > **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4DF0` | f32 | 0.0292969 | same | ([6A7C] - [6A80]) > **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4DF4` | f32 | 0.0292969 | same | ? > **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4DF8` | f32 | 10.9 | same | [4130] > **it** | `0x016580` can_bus_fault_watch |
| `0x0C4F10` | f32 | 0.015 | same | 1 > **it**<br>[6B4C] = ([6B4C] + ([6B34] - [6B4C]) * **it**) or ([6B4C] + ([6B34] - [6B4C]) * **it** or 1) | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F14` | f32 | 0.1 | same | 1 > **it**<br>[6B50] = ([6B50] + ([6B40] - [6B50]) * **it**) | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F18` | f32 | 70 | same | [6B38] = **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F1C` | f32 | 350 | same | **it** > [6B4C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F20` | f32 | 550 | same | **it** > [6B90] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F24` | f32 | 390 | same | **it** > [6B4C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F28` | f32 | 500 | same | **it** > [6B4C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F2C` | f32 | 320 | same | [6B4C] > **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F30` | f32 | 260 | same | [6B4C] > **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F34` | f32 | 5 | same | **it** > [6B3C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F38` | f32 | 2 | same | **it** > [6B44] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F3C` | f32 | 10 | same | [6B48] = (10 + [6B44] * **it**) | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F40` | f32 | 10 | same | [6B48] = (**it** + [6B44] * 10) | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F44` | f32 | 30 | same | [6B40] = ([6B4C] + **it**) or ([6B4C] + **it** or [6B38]) | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F48` | f32 | 550 | same | **it** > [6624] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F4C` | f32 | 450 | same | [6B30] > **it** | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4F50` | f32 | 460 | same | **it** > [6B30] | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C561C` | f32 | 0 | same | **it** > [6350] | `0x02B2D0` cold_start_condition_6BE4 |
| `0x0C5620` | f32 | 40 | same | **it** > [6350] | `0x02B2D0` cold_start_condition_6BE4 |
| `0x0C5624` | f32 | 5 | same | ? > **it** | `0x02B2D0` cold_start_condition_6BE4 |
| `0x0C562C` | f32 | 0 | same | **it** > [8EAC] | `0x02B2D0` cold_start_condition_6BE4 |
| `0x0C5630` | f32 | 2 | same | [65FC] > **it** | `0x02B334` cold_start_monitor_enables |
| `0x0C5634` | f32 | 0.37 | same | **it** > [62F8] | `0x02B334` cold_start_monitor_enables |
| `0x0C5638` | f32 | 150 | same | [6BC4] = ([6BC4] + (((([6BC0] + table 0AB674) + (0 * 0)) + **it**) - [6BC4]) * 0.1)<br>[6BCC] = ((table 0AB688 + **it**) * table 0AB444)<br>returns (((([6BC0] + table 0AB674) + (0 * 0)) + **it**) - [6BC4]) | `0x02B68E` p050e_input_filters<br>`0x02B7C0` p050e_heat_check |
| `0x0C563C` | f32 | 0.0008 | same | 1 > **it**<br>[6BC0] = ([6BC0] + ([61FC] - [6BC0]) * **it**) or ([6BC0] + ([61FC] - [6BC0]) * **it** or 1) | `0x02B68E` p050e_input_filters |
| `0x0C5640` | f32 | 0.1 | same | 1 > **it**<br>[6BC4] = ([6BC4] + (((([6BC0] + table 0AB674) + (0 * 0)) + 150) - [6BC4]) * **it**) | `0x02B68E` p050e_input_filters |
| `0x0C5644` | f32 | 0 | same | [6BC4] = ([6BC4] + (((([6BC0] + table 0AB674) + (0 * **it**)) + 150) - [6BC4]) * 0.1)<br>returns (((([6BC0] + table 0AB674) + (0 * **it**)) + 150) - [6BC4]) | `0x02B68E` p050e_input_filters |
| `0x0C5648` | f32 | 0 | same | **it** > ? | `0x02B7C0` p050e_heat_check |
| `0x0C564C` | f32 | 5 | same | **it** > [7FBC] | `0x02B7C0` p050e_heat_check |
| `0x0C5650` | f32 | 0 | same | ((-100 + **it**) + [895C]) > [6624] | `0x02B940` p050a_idle_check |
| `0x0CBBEF` | u8 | 1 | same | [6A44] >= **it** | `0x0267D8` purge_control_32ms |
| `0x0D2B60` | f32 | -100 | same | ((**it** + 0) + [895C]) > [6624] | `0x02B940` p050a_idle_check |
| `0x0D61CE` | u16 | 625 | same | [8C9A] >= **it** | `0x01E6C4` |
| `0x0D61DC` | u16 | 425 | same | [8C9C] >= **it** | `0x029C5A` p2101_test_enable |
| `0x0D61DE` | u16 | 425 | same | [8C9C] >= **it** | `0x02BF00` p0606_count_enable |
| `0x0D61E0` | u16 | 427 | same | [8C9C] >= **it** | `0x02A000` throttle_cutoff_test_window |
| `0x0D61E2` | u16 | 446 | same | [8C9C] >= **it** | `0x029C5A` p2101_test_enable |
| `0x0D61E4` | u16 | 446 | same | [627A] >= (**it** + 8)<br>argument r5 of 0x01EF78: (**it** + 3)<br>(**it** + 3) | `0x01F20E` keyoff_rest_store<br>`0x01EDD4` keyoff_rest_pass |
| `0x0D61E6` | u16 | 1211 | same | [8C9C] >= **it** | `0x02A182` ecu_test_step_window |
| `0x0D8A64` | u16 | 8 | same | [638C] = smooth([6388], [638C], (**it** * 0.00390625 + 0)) | `0x01FA9C` fuel_level_litres |
| `0x0D8A66` | u16 | 24 | same | (**it** * argument fr4) = 0<br>(**it** * argument fr4) >= 0<br>[5C84] >= **it** | `0x0133D8` tgv_motor_output<br>`0x013422` tumble_motor_line_read |
| `0x0D8A6A` | u16 | 0 | same | [67EC] >= **it** | `0x02303E` vehicle_speed_update |
| `0x0D8AA4` | u16 | 3 | same | [5C8C] = ([5C88] + **it**) | `0x013534` tumble_motor_line_sample |
| `0x0D8AA6` | u16 | 2 | same | [5C84] = (24 - **it**)<br>[5C8C] > (24 - **it**) | `0x013422` tumble_motor_line_read<br>`0x013534` tumble_motor_line_sample |
| `0x0D8AD4` | f32 | 96 | same | [6388] = (([5EC0] / ([5EC0] + **it**)) * 14) | `0x01FA9C` fuel_level_litres |

## Cells in the list

| Cell | Project name |
|---|---|
| `[20AC]` | ac_factory_run_passes |
| `[20B0]` | front_o2_dry_grams_kept |
| `[20C4]` | hold_ctl_target_B_rec |
| `[20CC]` | hold_ctl_setpoint_A_rec |
| `[20EC]` |  |
| `[20F4]` | plate_offset_record_20F4 |
| `[20FC]` |  |
| `[2104]` | throttle_zero_trim_idle |
| `[2138]` | motor_target_upper_limit_record |
| `[2140]` |  |
| `[2148]` |  |
| `[2150]` | throttle_spring_rest |
| `[2158]` | throttle_spring_rest_keyoff |
| `[2160]` | keyon_sample_rec_b |
| `[2168]` | throttle_spring_rest_keyoff_second |
| `[2184]` | coolant_at_engine_stop |
| `[21AC]` | tumble_valve_closed_end_1 |
| `[21B4]` |  |
| `[21BC]` | tumble_valve_open_end_1 |
| `[21C4]` |  |
| `[21D4]` | pedal_zero_sensor1 |
| `[21DC]` | pedal_zero_sensor2 |
| `[21E4]` |  |
| `[21EC]` |  |
| `[21F4]` |  |
| `[2200]` | pressure_ref_2200 |
| `[2208]` |  |
| `[2210]` | atm_pressure_kept |
| `[2218]` |  |
| `[2220]` |  |
| `[2224]` |  |
| `[222C]` |  |
| `[2234]` |  |
| `[2240]` | atm_pressure_estimate |
| `[224C]` | sai_learned_rise_224C |
| `[2260]` | intake_heat_soak_cell |
| `[2268]` |  |
| `[2270]` | outside_air_estimate_cell |
| `[2F80]` | air_pump_off_passes |
| `[365C]` | air_pump_time_1 |
| `[40C0]` |  |
| `[40C8]` | front_o2_resistance_ohms |
| `[4108]` | pressure_mmhg_4108 |
| `[4118]` | pedal1_scaled |
| `[4130]` | battery_voltage |
| `[4150]` | rpm_last_180deg |
| `[42FC]` | manifold_pressure_4ms |
| `[43FC]` | rear_o2_volts_raw |
| `[44A8]` |  |
| `[44AC]` |  |
| `[44B4]` |  |
| `[44B8]` |  |
| `[5BD8]` | ac_off_time_wanted |
| `[5BDA]` |  |
| `[5BDC]` |  |
| `[5BDE]` |  |
| `[5BDF]` | ac_brake_presses |
| `[5BE0]` |  |
| `[5BEC]` |  |
| `[5BF4]` |  |
| `[5BF6]` |  |
| `[5BF8]` |  |
| `[5BFA]` |  |
| `[5BFB]` |  |
| `[5BFC]` |  |
| `[5BFF]` |  |
| `[5C00]` |  |
| `[5C10]` | front_heater_duty_wanted |
| `[5C14]` | front_heater_duty_smoothed |
| `[5C18]` |  |
| `[5C1C]` |  |
| `[5C20]` |  |
| `[5C2C]` |  |
| `[5C30]` |  |
| `[5C34]` |  |
| `[5C3C]` | front_o2_dry_grams |
| `[5C40]` |  |
| `[5C4C]` |  |
| `[5C54]` |  |
| `[5C64]` |  |
| `[5C66]` |  |
| `[5C68]` |  |
| `[5C84]` |  |
| `[5C88]` |  |
| `[5C8C]` |  |
| `[5C98]` | wastegate_duty_pct |
| `[5CA8]` |  |
| `[5CB4]` | wg_duty_before_cap |
| `[5CBC]` | wg_duty_cap |
| `[5CC0]` |  |
| `[5CDC]` |  |
| `[5CE0]` |  |
| `[5CE8]` |  |
| `[5CEC]` |  |
| `[5CF0]` | target_boost_atm_factor_5CF0 |
| `[5CF4]` | target_boost_gear_factor_5CF4 |
| `[5CF8]` |  |
| `[5CFC]` |  |
| `[5D1C]` | msg_fuel_use |
| `[5D23]` |  |
| `[5D24]` | can_600_indicator_hold |
| `[5D64]` |  |
| `[5D74]` |  |
| `[5D94]` | f32_5D94_map_excess |
| `[5D9E]` | torque_cap_delay |
| `[5DA3]` |  |
| `[5DC0]` | shift_hint_on_passes |
| `[5DC2]` |  |
| `[5DC4]` |  |
| `[5DC8]` |  |
| `[5DCC]` |  |
| `[5DE4]` |  |
| `[5DE8]` | speed_change |
| `[5DEC]` | sidrive_reset_passes |
| `[5E20]` |  |
| `[5E2C]` |  |
| `[5E34]` |  |
| `[5E38]` |  |
| `[5E3C]` |  |
| `[5E46]` |  |
| `[5E4A]` |  |
| `[5EC0]` | fuel_sender_ohms |
| `[5EDA]` |  |
| `[5EF5]` |  |
| `[5EF8]` |  |
| `[5F08]` |  |
| `[5F09]` |  |
| `[5F0A]` |  |
| `[5F0C]` |  |
| `[5F0D]` |  |
| `[5F10]` |  |
| `[5F30]` | cruise_unit_target_speed |
| `[5F64]` |  |
| `[5F68]` |  |
| `[5F6C]` |  |
| `[5FA0]` |  |
| `[5FA4]` | wheel_speed_1 |
| `[5FA8]` | wheel_speed_2 |
| `[5FB0]` |  |
| `[5FB4]` |  |
| `[5FDA]` |  |
| `[5FDC]` | cruise_rearm_passes |
| `[5FDE]` |  |
| `[5FE0]` |  |
| `[5FE2]` |  |
| `[5FE4]` |  |
| `[5FE6]` |  |
| `[5FE8]` |  |
| `[5FEA]` |  |
| `[5FEC]` |  |
| `[5FEE]` |  |
| `[5FF0]` |  |
| `[5FFC]` | cruise_speed |
| `[6000]` |  |
| `[6050]` |  |
| `[6054]` |  |
| `[6058]` |  |
| `[605C]` |  |
| `[6064]` |  |
| `[606A]` |  |
| `[606C]` |  |
| `[6070]` | cruise_climb_factor |
| `[6078]` | hold_ctl_gain_G_rec |
| `[6080]` | hold_ctl_integrator_U_rec |
| `[6088]` | hold_power_demand |
| `[6090]` | hold_ctl_prop_term |
| `[6094]` | cruise_road_load |
| `[6098]` |  |
| `[609C]` | hold_ctl_demand |
| `[60AC]` | hold_ctl_torque_floor |
| `[60B0]` | hold_ctl_factor_lag_60B0 |
| `[60B4]` |  |
| `[60BC]` | hold_ctl_seed_60BC |
| `[60C4]` |  |
| `[60C8]` |  |
| `[60CC]` |  |
| `[60D0]` | hold_ctl_rec_AACEC_value |
| `[60D4]` |  |
| `[60F0]` |  |
| `[60F4]` |  |
| `[6100]` |  |
| `[6104]` |  |
| `[610C]` |  |
| `[6110]` |  |
| `[6114]` |  |
| `[6116]` |  |
| `[6118]` | hold_ctl_output_countdown |
| `[611A]` |  |
| `[611C]` |  |
| `[611E]` |  |
| `[6120]` |  |
| `[6122]` |  |
| `[6124]` |  |
| `[612C]` | hold_ctl_S_prev_body |
| `[6134]` | cruise_set_speed_lowest |
| `[6138]` | cruise_set_speed_highest |
| `[613C]` | cruise_set_speed_step |
| `[6140]` |  |
| `[6144]` |  |
| `[6148]` |  |
| `[614A]` | hold_ctl_deviation_counter |
| `[614C]` |  |
| `[614E]` |  |
| `[6150]` | cruise_stuck_button_passes |
| `[6152]` |  |
| `[6153]` | hold_ctl_rise_counter |
| `[6170]` | hold_ctl_deviation_flag |
| `[617C]` |  |
| `[617E]` |  |
| `[6180]` |  |
| `[6188]` |  |
| `[618A]` |  |
| `[618C]` |  |
| `[618E]` |  |
| `[6190]` |  |
| `[6192]` |  |
| `[6194]` |  |
| `[6196]` |  |
| `[61B0]` |  |
| `[61B4]` |  |
| `[61BA]` |  |
| `[61BE]` |  |
| `[61C6]` |  |
| `[61E4]` |  |
| `[61E5]` |  |
| `[61E6]` |  |
| `[61F4]` | option_byte_61F4 |
| `[61FC]` | manifold_pressure_mean |
| `[6200]` |  |
| `[620C]` | manifold_pressure |
| `[6210]` | manifold_pressure_minus_outside |
| `[6224]` | plate_heat_correction_wait |
| `[6226]` |  |
| `[6228]` | throttle_pos_main_unit |
| `[622C]` | throttle_pos_second_unit |
| `[6242]` |  |
| `[6250]` |  |
| `[625C]` |  |
| `[6260]` |  |
| `[6264]` |  |
| `[6268]` |  |
| `[626A]` |  |
| `[626C]` |  |
| `[6270]` | plate_stop_mean |
| `[6274]` |  |
| `[6278]` |  |
| `[627A]` |  |
| `[6288]` |  |
| `[628A]` |  |
| `[628C]` |  |
| `[6290]` |  |
| `[6298]` | plate_key_on_mean |
| `[62A0]` | plate_key_off_mean |
| `[62B0]` |  |
| `[62CC]` |  |
| `[62D4]` | throttle_plate_measured_P13 |
| `[62DC]` | throttle_plate_angle |
| `[62E4]` | plate_change_2calls |
| `[62F8]` | plate_opening_above_idle_plate |
| `[6300]` |  |
| `[6304]` |  |
| `[6308]` |  |
| `[630C]` |  |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_temp_70_on_fault |
| `[6364]` | intake_air_temp |
| `[636C]` |  |
| `[6370]` |  |
| `[637C]` | fuel_level_avg |
| `[6380]` |  |
| `[6388]` |  |
| `[638C]` |  |
| `[6394]` |  |
| `[6396]` |  |
| `[63A0]` |  |
| `[63AD]` | rear_o2_high_count |
| `[63C0]` | maf_window_mid_gps |
| `[63C4]` | mass_airflow_gps |
| `[63CC]` | airflow_smoothed_63CC |
| `[63D8]` | airflow_copy_63D8 |
| `[63DC]` | grev_airflow_over_679C |
| `[63E0]` | grev_airflow_over_6624 |
| `[63E4]` |  |
| `[63E8]` |  |
| `[63EC]` |  |
| `[63F0]` |  |
| `[63F8]` | engine_load |
| `[6400]` |  |
| `[6408]` |  |
| `[640C]` |  |
| `[6410]` |  |
| `[6414]` |  |
| `[6418]` | latch_hold_counter_6418 |
| `[6419]` |  |
| `[6438]` |  |
| `[6454]` |  |
| `[6458]` | u0_ratio_6458 |
| `[645C]` | u1_ratio_645C |
| `[6470]` |  |
| `[6472]` |  |
| `[6474]` |  |
| `[6476]` |  |
| `[6478]` |  |
| `[647A]` |  |
| `[6484]` |  |
| `[6490]` | pedal_sensor_1_smooth |
| `[6494]` |  |
| `[6498]` |  |
| `[64A0]` | pedal_travel_after_zero |
| `[64C0]` |  |
| `[64C4]` |  |
| `[64C8]` |  |
| `[64CC]` |  |
| `[64D0]` |  |
| `[64D4]` |  |
| `[64D8]` | accel_pedal |
| `[64F0]` | pedal_released_passes |
| `[64F2]` |  |
| `[6514]` |  |
| `[6530]` |  |
| `[6534]` |  |
| `[6540]` | front_o2_lambda_lag |
| `[6544]` |  |
| `[6548]` |  |
| `[655C]` | sai_pressure_slow |
| `[6568]` | pressure_copy_6568 |
| `[656C]` |  |
| `[6570]` | air_pump_line_pressure |
| `[6578]` | sai_pressure_keyed_mean |
| `[657C]` |  |
| `[6580]` |  |
| `[65DC]` |  |
| `[65DE]` |  |
| `[65E1]` | clutch_release_count |
| `[65E2]` |  |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6628]` | rpm_lag_k03125_capped |
| `[662C]` | rpm_lag_k05 |
| `[6630]` | rpm_lag_6630 |
| `[6634]` | rpm_change |
| `[6788]` | pedal_cell_64D8_lag_k018 |
| `[678C]` | pedal_cell_abs_deviation |
| `[6794]` | rec8_rpm_lag_k_0AAFAC |
| `[679C]` | rec8_rpm_map_speed_mode_filtered |
| `[67A4]` | rec8_rpm_offset_679C_minus_6624 |
| `[67EA]` |  |
| `[67EC]` | passes_since_crank_67EC |
| `[67EE]` |  |
| `[67F8]` |  |
| `[6810]` | gear_estimate |
| `[6812]` | gear_steady |
| `[6828]` |  |
| `[682C]` | coldest_temp_since_start_cell |
| `[6830]` |  |
| `[6834]` |  |
| `[6898]` | atm_pressure_current |
| `[68A4]` | plate_pressure_drop |
| `[68B0]` |  |
| `[68BC]` |  |
| `[68BE]` |  |
| `[68C0]` |  |
| `[68C2]` |  |
| `[68CC]` | sai_rise_sum_68CC |
| `[68D4]` | sai_flow_68D4 |
| `[68DC]` | sai_rise_ratio_68DC |
| `[68E0]` |  |
| `[68E8]` |  |
| `[68EA]` |  |
| `[6900]` |  |
| `[6902]` |  |
| `[6904]` |  |
| `[6906]` |  |
| `[690C]` |  |
| `[6910]` |  |
| `[6918]` |  |
| `[691C]` |  |
| `[6928]` |  |
| `[692C]` |  |
| `[6930]` |  |
| `[6934]` |  |
| `[6938]` |  |
| `[693C]` |  |
| `[6940]` |  |
| `[6944]` |  |
| `[69CC]` |  |
| `[69D0]` | unused_step_count_69D0 |
| `[69E0]` | unused_hold_69E0 |
| `[69F0]` | vapour_valve_share |
| `[69F4]` |  |
| `[6A14]` |  |
| `[6A20]` |  |
| `[6A22]` |  |
| `[6A24]` |  |
| `[6A26]` | purge_step_period_cell |
| `[6A3C]` |  |
| `[6A40]` |  |
| `[6A42]` |  |
| `[6A44]` |  |
| `[6A46]` |  |
| `[6A47]` |  |
| `[6A4A]` |  |
| `[6A64]` | adc_reference_last |
| `[6A7C]` |  |
| `[6A80]` |  |
| `[6A88]` |  |
| `[6A8C]` |  |
| `[6A8E]` |  |
| `[6A90]` |  |
| `[6A92]` |  |
| `[6A94]` |  |
| `[6AB6]` |  |
| `[6AB8]` |  |
| `[6ABA]` |  |
| `[6AC0]` | plate_at_cutoff_test |
| `[6AC4]` | second_chip_counter_still |
| `[6AC6]` |  |
| `[6AC8]` | second_chip_step_passes |
| `[6ACB]` |  |
| `[6AD8]` | plate_last_pass |
| `[6ADC]` |  |
| `[6ADE]` |  |
| `[6AE0]` |  |
| `[6B20]` | catalyst_heat_cells |
| `[6B24]` |  |
| `[6B28]` |  |
| `[6B2C]` |  |
| `[6B30]` | catalyst_heat_est |
| `[6B34]` |  |
| `[6B38]` |  |
| `[6B3C]` |  |
| `[6B40]` |  |
| `[6B44]` |  |
| `[6B48]` |  |
| `[6B4C]` |  |
| `[6B50]` |  |
| `[6B54]` |  |
| `[6B58]` |  |
| `[6B5C]` |  |
| `[6B90]` |  |
| `[6BC0]` |  |
| `[6BC4]` |  |
| `[6BC8]` |  |
| `[6BCC]` |  |
| `[6BD0]` | p050a_low_rpm_sum |
| `[6BD4]` |  |
| `[6BD8]` |  |
| `[6BDC]` | timing_under_reference_time |
| `[6BE0]` |  |
| `[6C40]` |  |
| `[6C42]` |  |
| `[6C58]` |  |
| `[721C]` | permanent_codes_write_state |
| `[77C8]` | cl_lambda_target_out |
| `[7C9D]` | overrun_cut_on |
| `[7D04]` | torque_cap_percent |
| `[7D5C]` | fuel_ratio_lag_fast |
| `[7D60]` | fuel_ratio_lag_60 |
| `[7D68]` | fn_03CD4A_out |
| `[7D94]` | injection_time |
| `[7FBC]` | integ_7FBC |
| `[842C]` | final_plate_target |
| `[8798]` | idle_air_plate |
| `[895C]` | idle_speed_target_final |
| `[8998]` | idle_feedback_air_term |
| `[8A14]` | idle_air_learned_sum |
| `[8B30]` | idle_air_drift_correction_8B30 |
| `[8C98]` | passes_with_65A9_on |
| `[8C9A]` | passes_with_65A9_off |
| `[8C9C]` | ecu_test_step |
| `[8CE0]` | motor_position_target |
| `[8D4C]` | servo_duty_percent |
| `[8DE4]` | front_o2_lambda |
| `[8DE8]` | adc_reference_volts |
| `[8EAC]` | engine_off_seconds_keyon |
| `[FF80]` |  |
