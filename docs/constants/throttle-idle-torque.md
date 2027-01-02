# Numbers no definition names: Throttle, idle speed, requested torque

423 single numbers read by the code at `0x050000`..`0x057FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
The access lock code (service 27) is left out of this page on purpose.

**What stands out**

* **The tune changed none of these numbers.** 20.19c and 20.19e carry the stock value in every row.
* **Idle speed:** the 100 rpm offsets (`0x0D6520`..`0x0D652C`) are for an automatic in gear only; on this manual car the term is 0. A battery under 12 V (`0x0D6274`) for long enough sets a floor of 800 rpm (`0x0D6270`), which is under the tune's warm target of 1000.
* **Extra idle air:** electric loads 0.17, 0.18 and 0.25 (`0x0D66D0`..`0x0D66D8`), not over 0.6 in all (`0x0D66CC`); fans 0.06 and 0.3 (`0x0D66E8`, `0x0D66EC`).
* **Learned idle air** is updated from 70 °C coolant, within 35 rpm of the target (`0x0D65A4`, `0x0D65A8`, `0x0D65AC`).
* **Anti-stall air** works from 55 to 60 °C coolant (`0x0D6728`, `0x0D672C`).
* **Throttle motor control:** gains 768 and 1280 once the target is nearly reached (`0x0D6194`, `0x0D6196`), other gains while it moves, motor command limited to 2048 = 100 % (`0x0D61A0`, `0x0D620A`).
* **Torque cap feedback** moves by 0.6 per pass, up to 150 either way (`0x0D633C`..`0x0D6348`).
* **Key-off throttle tests** start under 200 rpm (300 in `0x0D6370` less 100 in `0x0D6374`, item 1136), with the throttle supply over 6 to 6.2 V.
<!-- notes -->

| Address | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|
| `0x0C303B` | u8 | 4 | same | **it** > 5 | `0x05668E` throttle_steady_on_stop |
| `0x0C32FC` | f32 | 0.2441 | same | **it** > \|[8CB0] - ?\| | `0x05668E` throttle_steady_on_stop |
| `0x0D614C` | u8 | 90 | same | **it** = 90 | `0x0554EC` plate_floor_8C14 |
| `0x0D614D` | u8 | 0 | same | **it** = 0 | `0x0567F6` |
| `0x0D614E` | u8 | 0 | same | **it** = 0 | `0x0568D8` throttle_phase_learn_stop |
| `0x0D614F` | u8 | 255 | same | **it** = 0 | `0x0568D8` throttle_phase_learn_stop |
| `0x0D6150` | u8 | 0 | same | **it** = 0 | `0x05698A` |
| `0x0D6151` | u8 | 90 | same | **it** = 0 | `0x056220` ecu_test_step_counter_8C9C |
| `0x0D6152` | u8 | 90 | same | **it** = 90 | `0x056430` |
| `0x0D6153` | u8 | 255 | same | **it** = 0 | `0x056502` throttle_tests_allowed |
| `0x0D6154` | u8 | 0 | same | **it** = 0 | `0x056502` throttle_tests_allowed |
| `0x0D6155` | u8 | 0 | same | **it** = 0 | `0x056502` throttle_tests_allowed |
| `0x0D6177` | u8 | 1 | same | **it** = 1<br>returns **it** | `0x056CB4` second_chip_restart_key_on |
| `0x0D6178` | u8 | 0 | same | **it** = 1 | `0x056CDE` second_chip_restart_update |
| `0x0D6179` | u8 | 11 | same | [8D62] > **it** | `0x056FB0` |
| `0x0D617A` | u8 | 0 | same | **it** = 0 | `0x05755A` |
| `0x0D617D` | u8 | 1 | same | **it** = 0 | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D617E` | u8 | 90 | same | **it** = 90 | `0x050720` min_idle_air_target_and_slew |
| `0x0D617F` | u8 | 0 | same | **it** = 0 | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D6180` | u8 | 0 | same | **it** = 0 | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D6181` | u8 | 0 | same | **it** = 0 | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6182` | u8 | 0 | same | **it** = 0 | `0x051EF4` idle_feedback_candidate_and_tracking |
| `0x0D6183` | u8 | 1 | same | **it** = 0 | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6184` | u8 | 90 | same | **it** = 90 | `0x053ED8` idle_air_timing_term |
| `0x0D6185` | u8 | 8 | same | [8BCC] >= **it** | `0x054852` idle_air_speed_sag_term |
| `0x0D6186` | u8 | 1 | same | **it** = 1 | `0x054B18` anti_stall_enable_8BA1 |
| `0x0D6187` | u8 | 125 | same | [8BA0] > **it** | `0x054BF2` idle_target_ramp_8B8C |
| `0x0D6188` | u8 | 1 | same | **it** = 1 | `0x055D10` throttle_rundown_target |
| `0x0D6189` | u8 | 0 | same | **it** = 0 | `0x05408C` air_term_8B14 |
| `0x0D618A` | u16 | 2883 | same | ([8D18] * **it**) >= 0<br>argument r4 of 0x0BDD5A: ([624A] * **it**)<br>([624A] * **it**) | `0x05703C`<br>`0x056ED4` |
| `0x0D618C` | u16 | 61288 | same | argument r5 of 0x0BE654: ?<br>shll16 of **it** | `0x056ED4` |
| `0x0D618E` | u16 | 0 | same | [8D48] = **it**<br>[8D32] = **it**<br>[8D48] = 0x0BDD5A() or **it** | `0x056E78`<br>`0x056ED4`<br>`0x05755A` |
| `0x0D6190` | u16 | 63317 | same | ([8D1A] * **it**) >= 0 | `0x05703C` |
| `0x0D6192` | u16 | 62850 | same | ([8D1A] * **it**) >= 0 | `0x05703C` |
| `0x0D6194` | u16 | 768 | same | argument r4 of 0x0BDD1C: (**it** + 32768)<br>(**it** + 32768) | `0x0571A4` |
| `0x0D6196` | u16 | 1280 | same | argument r4 of 0x0BDD1C: (**it** + 32768)<br>(**it** + 32768) | `0x0571A4` |
| `0x0D6198` | u16 | 768 | same | [8D22] = **it**<br>[8D26] = **it** | `0x056E78` |
| `0x0D619A` | u16 | 1280 | same | [8D24] = **it**<br>[8D44] = **it**<br>[8D44] = (0x0BDD1C() - 32768) or **it** | `0x056E78`<br>`0x0571A4` |
| `0x0D619C` | u16 | 230 | same | (**it** * [8D22]) >= 0<br>? >= 32767<br>32767 or ? > [8D1E] | `0x05721E` |
| `0x0D619E` | u16 | 282 | same | (**it** * [8D24]) >= 0<br>? > ? | `0x05721E` |
| `0x0D61A0` | u16 | 2048 | same | [8D3A] >= **it** | `0x0572FE` |
| `0x0D61A2` | u16 | 63488 | same | [8D3A] > **it** | `0x0572FE` |
| `0x0D61A4` | u16 | 0 | same | [8D48] = **it** or 0<br>returns **it** or [8D60] or 0 or 0 or [8D48] | `0x057492` |
| `0x0D61A6` | u16 | 0 | same | [8D48] = 0 or **it**<br>returns 0 or [8D60] or 0 or **it** or [8D48] | `0x057492` |
| `0x0D61A8` | u16 | 0 | same | [8D32] = **it** | `0x05755A` |
| `0x0D61AA` | u16 | 240 | same | **it** = ?<br>(([8D48] * **it**) + ([8D32] * 240)) >= 0 | `0x05763E` |
| `0x0D61AC` | u16 | 240 | same | **it** = ?<br>(([8D48] * 240) + ([8D32] * **it**)) >= 0 | `0x05763E` |
| `0x0D61AE` | u16 | 0 | same | [8D36] = **it**<br>returns **it** | `0x057738` |
| `0x0D61B0` | u16 | 0 | same | [8D36] = **it**<br>returns **it** | `0x057738` |
| `0x0D61B2` | u16 | 37500 | same | [8986] > **it** | `0x051558` idle_target_low_battery_8944 |
| `0x0D61B4` | u16 | 1250 | same | [67EC] >= **it** | `0x051558` idle_target_low_battery_8944 |
| `0x0D61B6` | u16 | 1250 | same | [8982] >= **it** | `0x051558` idle_target_low_battery_8944 |
| `0x0D61B8` | u16 | 1250 | same | [8984] >= **it** | `0x051558` idle_target_low_battery_8944 |
| `0x0D61BA` | u16 | 60 | same | [8B4C] >= **it** | `0x054640` idle_air_drift_sample |
| `0x0D61BC` | u16 | 937 | same | [67EC] >= **it** | `0x054640` idle_air_drift_sample |
| `0x0D61BE` | u16 | 125 | same | [8A2C] >= **it**<br>[8B4A] >= **it** | `0x052644` idle_air_learn_permit<br>`0x054260` idle_air_drift_correction |
| `0x0D61C0` | u16 | 100 | same | [346C] > **it** | `0x055062` learned_idle_air_record_update |
| `0x0D61C2` | u16 | 7500 | same | [67EC] >= **it** | `0x0550EE` idle_air_average_learn |
| `0x0D61C4` | u16 | 1 | same | [8C80] >= **it** | `0x055BD8` throttle_press_shut_target |
| `0x0D61C6` | u16 | 1 | same | [8C82] >= **it** | `0x055BD8` throttle_press_shut_target |
| `0x0D61C8` | u16 | 6 | same | [8C9A] >= **it** | `0x055F62` count_passes_65A9 |
| `0x0D61CA` | u16 | 1875 | same | [8C9A] > **it** | `0x0567A6` second_reader_three_bytes |
| `0x0D61CC` | u16 | 375 | same | [8C9A] >= **it** | `0x0567F6` |
| `0x0D61CE` | u16 | 625 | same | [8C9A] >= **it**<br>[8C98] >= **it**<br>[8C98] > (**it** + 1225) | `0x0568D8` throttle_phase_learn_stop<br>`0x05698A` |
| `0x0D61D0` | u16 | 4 | same | [8CD2] > **it** | `0x056220` ecu_test_step_counter_8C9C |
| `0x0D61D2` | u16 | 4 | same | [8CD4] > **it** | `0x056220` ecu_test_step_counter_8C9C |
| `0x0D61D4` | u16 | 38 | same | [8C9C] >= **it** | `0x056430` |
| `0x0D61D6` | u16 | 50 | same | [8C9C] >= **it**<br>[8C9C] = **it** | `0x056430`<br>`0x056BB8` throttle_spring_test_target |
| `0x0D61D8` | u16 | 225 | same | **it** >= 2<br>[8C9C] >= (**it** + -2) or 0<br>[8C9C] >= **it** | `0x056220` ecu_test_step_counter_8C9C<br>`0x056430` |
| `0x0D61DA` | u16 | 425 | same | **it** >= 2<br>[8C9C] >= (**it** + -2) or 0<br>[8C9C] >= **it** | `0x056220` ecu_test_step_counter_8C9C<br>`0x056430` |
| `0x0D61DC` | u16 | 425 | same | [8C9C] >= **it** | `0x056430` |
| `0x0D61DE` | u16 | 425 | same | [8C9C] >= **it**<br>[8C9C] = **it** | `0x056BB8` throttle_spring_test_target<br>`0x056CDE` second_chip_restart_update |
| `0x0D61E0` | u16 | 427 | same | [8C9C] >= **it** | `0x056DB8` throttle_driver_enable_8D04 |
| `0x0D61E2` | u16 | 446 | same | [8C9C] >= **it** | `0x056430` |
| `0x0D61E4` | u16 | 446 | same | [8C9C] >= **it** | `0x0563D8` output_bit_0200_F75E |
| `0x0D61E6` | u16 | 1211 | same | **it** >= 2<br>[8C9C] >= (**it** + -2) or 0<br>[8C9C] = (225 + -2) or ([8C9C] + 1) or (425 + -2) or 0 or (**it** + -2) | `0x056220` ecu_test_step_counter_8C9C |
| `0x0D61E8` | u16 | 1225 | same | [8C9C] >= **it**<br>[8C98] > (625 + **it**) | `0x0565A2` delayed_copy_of_65A9<br>`0x05698A` |
| `0x0D61EA` | u16 | 0 | same | [8C98] >= **it** | `0x056502` throttle_tests_allowed |
| `0x0D61EC` | u16 | 2000 | same | [8C9A] >= **it** | `0x0565A2` delayed_copy_of_65A9 |
| `0x0D61EE` | u16 | 10 | same | [8CC8] >= **it** | `0x05668E` throttle_steady_on_stop |
| `0x0D61F0` | u16 | 5 | same | [8C9E] >= **it**<br>[8CAF] = ? | `0x056762` throttle_rundown_motor_pushing |
| `0x0D61F2` | u16 | 63 | same | [8CF4] > **it** | `0x056B02` pedal_fault_plate_target |
| `0x0D61FA` | u16 | 16 | same | 0x0BDD88() > **it**<br>argument r6 of 0x0571A4: **it**<br>argument r6 of 0x05721E: **it** | `0x056F40`<br>`0x05776A` |
| `0x0D61FC` | u16 | 1311 | same | [8D3E] = 0 or ([8D3E] + **it**) | `0x05776A` |
| `0x0D61FE` | u16 | 10 | same | [8D5C] > **it** | `0x057492` |
| `0x0D6200` | u16 | 5 | same | [8D3C] > ([8D60] + **it**) | `0x057492` |
| `0x0D6202` | u16 | 5 | same | [8D3C] >= ([8D60] - **it**) | `0x057492` |
| `0x0D6204` | u16 | 2048 | same | argument r6 of 0x0BDD5A: ?<br>neg of **it**<br>swap.w of **it** | `0x0577E6` |
| `0x0D6206` | u16 | 1828 | same | 0x0BDD88() > **it** | `0x05783C` |
| `0x0D6208` | u16 | 20 | same | 0x0BDD88() >= **it** | `0x05783C` |
| `0x0D620A` | u16 | 2048 | same | [8D40] = **it** or 0 or 0x0BDD88() | `0x05783C` |
| `0x0D620C` | u16 | 0 | same | [8D40] = 2048 or **it** or 0x0BDD88() | `0x05783C` |
| `0x0D6216` | u16 | 8 | same | [891A] = **it** | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D6218` | u16 | 8 | same | [8912] = **it**<br>[8912] = ([8912] + -1) or **it** | `0x050720` min_idle_air_target_and_slew<br>`0x050A5A` idle_feedback_enable_50A5A |
| `0x0D621A` | u16 | 256 | same | [67EC] > **it** | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D621C` | u16 | 625 | same | [67EC] >= **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D621E` | u16 | 0 | same | [8980] >= **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6220` | u16 | 3516 | same | [897E] > **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6222` | u16 | 5 | same | [898A] >= **it** | `0x051A50` idle_floor1_window_counter |
| `0x0D6224` | u16 | 0 | same | [898E] >= **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6226` | u16 | 24 | same | [897C] > **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6228` | u16 | 24 | same | [897C] > **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D622A` | u16 | 375 | same | [898C] >= **it** | `0x051400` idle_target_floor_by_cams_8968 |
| `0x0D622C` | u16 | 94 | same | [8988] >= **it** | `0x051558` idle_target_low_battery_8944 |
| `0x0D622E` | u16 | 25 | same | [8A00] > **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6230` | u16 | 25 | same | [8A02] > **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6232` | u16 | 124 | same | [8A0C] > **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6234` | u16 | 128 | same | [8A08] > **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6236` | u16 | 0 | same | **it** = 0<br>[8A0A] > **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6238` | u16 | 0 | same | **it** = 0<br>[8A06] > **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D623A` | u16 | 0 | same | **it** = 0<br>[8A04] > **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D623C` | u16 | 125 | same | [67EC] >= **it** | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D623E` | u16 | 125 | same | [8A26] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6240` | u16 | 0 | same | [8A2E] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6242` | u16 | 0 | same | [8A30] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6244` | u16 | 0 | same | [8A30] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6246` | u16 | 8192 | same | [8A32] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6248` | u16 | 250 | same | [8A28] >= **it**<br>[8A2A] >= **it**<br>[8BEE] >= **it** | `0x052BCE` idle_air_learn_cells<br>`0x0550EE` idle_air_average_learn |
| `0x0D624A` | u16 | 250 | same | [67EC] >= **it** | `0x052F80` air_term_8A40_step |
| `0x0D624C` | u16 | 125 | same | [8A46] >= **it** | `0x052F80` air_term_8A40_step |
| `0x0D624E` | u16 | 38 | same | [8A44] >= **it** | `0x052F80` air_term_8A40_step |
| `0x0D6250` | u16 | 0 | same | [8A76] >= **it** | `0x053248` steering_air_request |
| `0x0D6252` | u16 | 0 | same | [8A78] >= **it** | `0x053248` steering_air_request |
| `0x0D6254` | u16 | 6 | same | [8A7A] >= **it** | `0x05336A` idle_air_steering |
| `0x0D6256` | u16 | 4 | same | [8A7C] = **it** | `0x053498` idle_air_steering_edge_8A6C |
| `0x0D6258` | u16 | 0 | same | [8A9E] > **it** | `0x05363A` |
| `0x0D625A` | u16 | 250 | same | [67EC] > **it** | `0x0536BC` idle_air_in_gear_at |
| `0x0D625C` | u16 | 4 | same | [8AF4] >= **it** or 4<br>[8AF6] >= **it** or 4 | `0x053C7E` after_start_air_warm_fade<br>`0x053D78` after_start_air_fade |
| `0x0D625E` | u16 | 4 | same | [8AF4] >= 4 or **it**<br>[8AF6] >= 4 or **it** | `0x053C7E` after_start_air_warm_fade<br>`0x053D78` after_start_air_fade |
| `0x0D6260` | u16 | 625 | same | [67EC] >= **it** | `0x054CA2` anti_stall_air_calc |
| `0x0D6262` | u16 | 250 | same | [8BCE] >= **it** | `0x054CA2` anti_stall_air_calc |
| `0x0D6264` | u16 | 1 | same | [8C90] >= **it** | `0x055D10` throttle_rundown_target |
| `0x0D6266` | u16 | 1 | same | [8C92] >= **it** | `0x055D10` throttle_rundown_target |
| `0x0D6268` | u16 | 625 | same | [67EC] >= **it** | `0x05408C` air_term_8B14 |
| `0x0D6270` | f32 | 800 | same | [8944] = **it** | `0x051558` idle_target_low_battery_8944 |
| `0x0D6274` | f32 | 12 | same | [894C] = **it** | `0x051558` idle_target_low_battery_8944 |
| `0x0D627C` | f32 | 11.5 | same | **it** > [4130] | `0x051558` idle_target_low_battery_8944 |
| `0x0D6280` | f32 | 1000 | same | min([5E70], **it**)<br>max((((min(max([8920], [893C]), [8958]) + [8960]) - [8934]) - [8948]), min([5E70], **it**)) | `0x0517A0` idle_target_final |
| `0x0D6284` | f32 | 10 | same | [63C4] > **it** | `0x054640` idle_air_drift_sample |
| `0x0D6288` | f32 | 1.8 | same | **it** > [63C4] | `0x054640` idle_air_drift_sample |
| `0x0D628C` | f32 | -30 | same | **it** > [6350] | `0x054640` idle_air_drift_sample |
| `0x0D6290` | f32 | 3000 | same | [6624] > **it** | `0x054640` idle_air_drift_sample |
| `0x0D6294` | f32 | 0.001 | same | **it** > [8434] | `0x054640` idle_air_drift_sample |
| `0x0D6298` | f32 | 0.1 | same | **it** > \|[87A4] - 0\| | `0x054640` idle_air_drift_sample |
| `0x0D629C` | f32 | 0.25 | same | [8B20] = smooth([63C4], [8B20], **it**) | `0x054640` idle_air_drift_sample |
| `0x0D62A0` | f32 | 1 | same | [8B24] = max(smooth(([87A0] + -[8A1C] * **it**), [8B24], 0.25), 0)<br>returns max(smooth(([87A0] + -[8A1C] * **it**), [8B24], 0.25), 0) | `0x054640` idle_air_drift_sample |
| `0x0D62A4` | f32 | 0.25 | same | [8B24] = max(smooth(([87A0] + -[8A1C] * 1), [8B24], **it**), 0)<br>returns max(smooth(([87A0] + -[8A1C] * 1), [8B24], **it**), 0) | `0x054640` idle_air_drift_sample |
| `0x0D62A8` | f32 | 0.1 | same | **it** > [8998] | `0x05456E` idle_air_drift_reference |
| `0x0D62AC` | f32 | -0.5 | same | [8B38] > **it** | `0x054260` idle_air_drift_correction |
| `0x0D62B0` | f32 | 0.3 | same | **it** > [8B38] | `0x054260` idle_air_drift_correction |
| `0x0D62B4` | f32 | -1.25 | same | [8B30] > **it** | `0x054260` idle_air_drift_correction |
| `0x0D62B8` | f32 | 0.7 | same | **it** > [8B30] | `0x054260` idle_air_drift_correction |
| `0x0D62BC` | f32 | 0.0008 | same | [8B2C] = limit(([8B2C] + **it**), [8B3C] to 1.8) | `0x054260` idle_air_drift_correction |
| `0x0D62C0` | f32 | 0.0002 | same | ([8B2C] + **it**)<br>min(([8B2C] + **it**), 0) | `0x054260` idle_air_drift_correction |
| `0x0D62C4` | f32 | 0.0008 | same | ([8B2C] - **it**)<br>limit(([8B2C] + 0.0008) or ([8B2C] - **it**), [8B3C] to 1.8) | `0x054260` idle_air_drift_correction |
| `0x0D62C8` | f32 | 0.0002 | same | ([8B2C] - **it**)<br>max(([8B2C] - **it**), 0) | `0x054260` idle_air_drift_correction |
| `0x0D62CC` | f32 | 1.8 | same | [8B2C] = limit(([8B2C] + 0.0008), [8B3C] to **it**) | `0x054260` idle_air_drift_correction |
| `0x0D62D0` | f32 | 0 | same | [8B3C] = **it** | `0x054260` idle_air_drift_correction |
| `0x0D62D4` | f32 | -1.8 | same | [8B3C] = **it** | `0x054260` idle_air_drift_correction |
| `0x0D62D8` | f32 | -0.5 | same | [8B38] > **it** | `0x054260` idle_air_drift_correction |
| `0x0D62DC` | f32 | 0.5 | same | **it** > [8B38]<br>[8B34] = limit(max((([8B38] - **it**) * 1), [8B34]), [8B40] to 0.5) | `0x054260` idle_air_drift_correction |
| `0x0D62E0` | f32 | 1 | same | [8B34] = limit(max((([8B38] - 0.5) * **it**), [8B34]), [8B40] to 0.5) | `0x054260` idle_air_drift_correction |
| `0x0D62E4` | f32 | 0.0002 | same | min(([8B34] + **it**), 0)<br>([8B34] + **it**) | `0x054260` idle_air_drift_correction |
| `0x0D62E8` | f32 | 0.0002 | same | max(([8B34] - **it**), 0)<br>([8B34] - **it**) | `0x054260` idle_air_drift_correction |
| `0x0D62EC` | f32 | 0 | same | [8B40] = **it** or 0 | `0x054260` idle_air_drift_correction |
| `0x0D62F0` | f32 | 0 | same | [8B40] = 0 or **it** | `0x054260` idle_air_drift_correction |
| `0x0D62F4` | f32 | 0.5 | same | [8B34] = limit(max((([8B38] - 0.5) * 1), [8B34]), [8B40] to **it**) | `0x054260` idle_air_drift_correction |
| `0x0D62F8` | f32 | 0.1 | same | **it** > [3464] | `0x055062` learned_idle_air_record_update |
| `0x0D62FC` | f32 | -0.1 | same | [3464] > **it** | `0x055062` learned_idle_air_record_update |
| `0x0D6300` | f32 | 0.07 | same | ([345C] + **it**)<br>limit([3464] or ([345C] + **it**) or ([345C] - 0.04), 0 to 6) | `0x055062` learned_idle_air_record_update |
| `0x0D6304` | f32 | 0.04 | same | ([345C] - **it**)<br>limit([3464] or ([345C] + 0.07) or ([345C] - **it**), 0 to 6) | `0x055062` learned_idle_air_record_update |
| `0x0D6308` | f32 | 0 | same | [345C] = limit([3464], **it** to 6) | `0x055062` learned_idle_air_record_update |
| `0x0D630C` | f32 | 6 | same | [345C] = limit([3464], 0 to **it**) | `0x055062` learned_idle_air_record_update |
| `0x0D6310` | f32 | -40 | same | **it** > [6354] | `0x0550EE` idle_air_average_learn |
| `0x0D6314` | f32 | 80 | same | **it** > [6350] | `0x0550EE` idle_air_average_learn |
| `0x0D6318` | f32 | 0.2 | same | [8BE4] = **it** or 0 or 0 | `0x0550EE` idle_air_average_learn |
| `0x0D631C` | f32 | 0 | same | [8BE4] = 0.2 or **it** or 0 | `0x0550EE` idle_air_average_learn |
| `0x0D6320` | f32 | 0 | same | [8BE4] = 0.2 or 0 or **it** | `0x0550EE` idle_air_average_learn |
| `0x0D6324` | f32 | 50 | same | **it** > [65FC] | `0x0552CE` speed_warmth_term |
| `0x0D6328` | f32 | 100 | same | [8BDC] = **it**<br>[8BDC] = limit(**it**, 0 to 170) | `0x054FC4`<br>`0x0552CE` speed_warmth_term |
| `0x0D632C` | f32 | 170 | same | [8BDC] = limit(100, 0 to **it**) | `0x0552CE` speed_warmth_term |
| `0x0D6330` | f32 | 6.5 | same | [8C14] = min([8C1C], **it**)<br>returns min([8C1C], **it**) | `0x0554EC` plate_floor_8C14 |
| `0x0D6334` | f32 | 0 | same | **it** > [8C6C] | `0x055A74` torque_cap_feedback |
| `0x0D6338` | f32 | 3 | same | **it** > [8C6C] | `0x055A74` torque_cap_feedback |
| `0x0D633C` | f32 | -150 | same | [8C64] = limit((-0.6 + [8C64]), **it** to 150)<br>returns limit((-0.6 + [8C64]), **it** to 150) | `0x055A74` torque_cap_feedback |
| `0x0D6340` | f32 | 150 | same | [8C64] = limit((-0.6 + [8C64]), -150 to **it**)<br>returns limit((-0.6 + [8C64]), -150 to **it**) | `0x055A74` torque_cap_feedback |
| `0x0D6344` | f32 | -0.6 | same | [8C64] = limit((**it** + [8C64]), -150 to 150)<br>returns limit((**it** + [8C64]), -150 to 150) | `0x055A74` torque_cap_feedback |
| `0x0D6348` | f32 | 0.6 | same | ([8C64] + **it**)<br>limit((-0.6 + [8C64]) or ([8C64] + **it**), -150 to 150) | `0x055A74` torque_cap_feedback |
| `0x0D634C` | f32 | 10.4 | same | [8C70] > **it** | `0x055B24` |
| `0x0D6350` | f32 | 8.776 | same | ([20F4] + **it**) > [6228]<br>[8C7C] = ([20F4] + **it**) | `0x055BD8` throttle_press_shut_target |
| `0x0D6354` | f32 | 10.776 | same | ([20F4] + **it**) > [6228]<br>(([20F4] + **it**) - 0.1221) > [6228]<br>[8C7C] = min((([20F4] + **it**) - 0.1221), ([842C] + [20F4])) | `0x055BD8` throttle_press_shut_target |
| `0x0D6358` | f32 | 0.1221 | same | (([20F4] + 10.776) - **it**) > [6228]<br>[8C7C] = min((([20F4] + 10.776) - **it**), ([842C] + [20F4])) | `0x055BD8` throttle_press_shut_target |
| `0x0D635C` | f32 | 0 | same | [8C7C] = max(([8C7C] - 0), **it**) | `0x055BD8` throttle_press_shut_target |
| `0x0D6360` | f32 | 0 | same | [8C7C] = max(([8C7C] - **it**), 0) | `0x055BD8` throttle_press_shut_target |
| `0x0D6364` | f32 | 0.4 | same | ([8C7C] - **it**)<br>max(([8C7C] - 0) or [8C7C] or ([8C7C] - **it**), 0) | `0x055BD8` throttle_press_shut_target |
| `0x0D6368` | f32 | 100 | same | **it** > [6624] | `0x0567F6` |
| `0x0D636C` | f32 | 8100 | same | **it** > [6624] | `0x0567F6` |
| `0x0D6370` | f32 | 300 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x05604E` throttle_keyoff_phases |
| `0x0D6374` | f32 | 100 | same | (300 - **it**) > [6624] | `0x05604E` throttle_keyoff_phases |
| `0x0D6378` | f32 | 6.2 | same | **it** > [63B0]<br>(**it** - 0.2) > [63B0] | `0x05604E` throttle_keyoff_phases |
| `0x0D637C` | f32 | 0.2 | same | (6.2 - **it**) > [63B0] | `0x05604E` throttle_keyoff_phases |
| `0x0D6380` | f32 | 6 | same | **it** > [63B0]<br>**it** > [6598] | `0x05604E` throttle_keyoff_phases<br>`0x056430` |
| `0x0D6384` | f32 | 6.2 | same | **it** > [63B0]<br>**it** > [6598] | `0x05604E` throttle_keyoff_phases<br>`0x056430` |
| `0x0D6388` | f32 | 0.1221 | same | \|[6228] - [8CB0]\| > **it** | `0x056220` ecu_test_step_counter_8C9C |
| `0x0D638C` | f32 | 6 | same | **it** > [63B0] | `0x056502` throttle_tests_allowed |
| `0x0D6390` | f32 | 95 | same | **it** > \|[8D4C] - 0\| | `0x05668E` throttle_steady_on_stop |
| `0x0D6394` | f32 | 0.8 | same | **it** > \|[8CB0] - ?\| | `0x05668E` throttle_steady_on_stop |
| `0x0D6398` | f32 | 0 | same | [8CF0] = ([2150] - **it**)<br>[8CF0] = min(([2150] - **it**), ([8798] + [20F4]))<br>returns min(([2150] - **it**), ([8798] + [20F4])) | `0x056AEC` pedal_fault_plate_target_start<br>`0x056B02` pedal_fault_plate_target |
| `0x0D639C` | f32 | 0.009 | same | ([8CF0] + **it**)<br>min(([2150] - 0), ([8798] + [20F4]) or ([8CF0] + **it**)) | `0x056B02` pedal_fault_plate_target |
| `0x0D63A0` | f32 | 7 | same | [8CF8] = **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D63A4` | f32 | 40 | same | near([8CF8], **it**, +-0.00190735) = 0<br>[8CF8] = min(([8CF8] + 0.25), **it**) | `0x056220` ecu_test_step_counter_8C9C<br>`0x056BB8` throttle_spring_test_target |
| `0x0D63A8` | f32 | 0.25 | same | [8CF8] = min(([8CF8] + **it**), 40) | `0x056BB8` throttle_spring_test_target |
| `0x0D63AC` | f32 | 1 | same | ([8CF8] + 0.25 or **it**)<br>min(([8CF8] + 0.25) or ([8CF8] + 0.25 or **it**), 40) | `0x056BB8` throttle_spring_test_target |
| `0x0D63B0` | f32 | 18.111 | same | [8CF8] > **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D63B4` | f32 | 10 | same | [8CF8] = **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D63B8` | f32 | 0.6 | same | [8CF8] = max(([8CF8] - **it**), ([2150] - [20F4])) | `0x056BB8` throttle_spring_test_target |
| `0x0D63BC` | f32 | 45 | same | [8CF8] = **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D646C` | f32 | 100 | same | [87F4] = [87F0] or **it** or 0.01 or 0.01 | `0x050222` base_idle_air_by_coolant_87E8 |
| `0x0D6470` | f32 | 0.01 | same | [87F4] = [87F0] or 100 or **it** or 0.01 | `0x050222` base_idle_air_by_coolant_87E8 |
| `0x0D6474` | f32 | 0.01 | same | [87F4] = [87F0] or 100 or 0.01 or **it** | `0x050222` base_idle_air_by_coolant_87E8 |
| `0x0D6478` | f32 | 4 | same | **it** > [65FC] | `0x050222` base_idle_air_by_coolant_87E8 |
| `0x0D647C` | f32 | 0.5 | same | ([87FC] + **it**) or (? + **it**) > ?<br>([8824] + **it**) or (? + **it**) > ? | `0x050222` base_idle_air_by_coolant_87E8 |
| `0x0D6488` | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... | `0x050720` min_idle_air_target_and_slew |
| `0x0D648C` | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... | `0x050720` min_idle_air_target_and_slew |
| `0x0D6490` | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... | `0x050720` min_idle_air_target_and_slew |
| `0x0D6494` | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... | `0x050720` min_idle_air_target_and_slew |
| `0x0D6498` | f32 | 0.5 | same | [8900] = **it** or 1 | `0x050720` min_idle_air_target_and_slew |
| `0x0D649C` | f32 | -40 | same | [6350] > **it** | `0x050720` min_idle_air_target_and_slew |
| `0x0D64A0` | f32 | 1.2 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... | `0x050720` min_idle_air_target_and_slew |
| `0x0D64AC` | f32 | 10 | same | **it** > [65FC] | `0x0508AA` min_idle_air_floor_88EC |
| `0x0D64B0` | f32 | 60 | same | **it** > [6350] | `0x0508AA` min_idle_air_floor_88EC |
| `0x0D64B4` | f32 | 15 | same | **it** > [65FC] | `0x0508AA` min_idle_air_floor_88EC |
| `0x0D64B8` | f32 | 700 | same | ([895C] + **it**) > [890C]<br>([895C] + **it**) > [6624]<br>([895C] + **it**) > [89AC] | `0x050A5A` idle_feedback_enable_50A5A<br>`0x051BCE` idle_speed_aim_path |
| `0x0D64BC` | f32 | 0.25 | same | **it** > [8AE4] | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D64C0` | f32 | 1 | same | 0 > **it**<br>([895C] + **it**) > [6624] | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D64C4` | f32 | 0 | same | **it** > 1<br>([895C] + **it**) > [6624] | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D64C8` | f32 | 100 | same | [8B60] > **it** | `0x050A5A` idle_feedback_enable_50A5A |
| `0x0D64CC` | f32 | 119 | same | **it** > [6354] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64D0` | f32 | 70 | same | **it** > [6350] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64D4` | f32 | 4 | same | **it** > [65FC] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64D8` | f32 | 510 | same | **it** > [65FC] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64E4` | f32 | 0.292 | same | (12.8 - **it**) > [4130] | `0x051A50` idle_floor1_window_counter |
| `0x0D64E8` | f32 | 800 | same | [8940] = **it** or 750 or 800 or 0 | `0x050E0C` idle_target_state_table_floors |
| `0x0D64EC` | f32 | 750 | same | [8940] = 800 or **it** or 800 or 0 | `0x050E0C` idle_target_state_table_floors |
| `0x0D64F0` | f32 | 800 | same | [8940] = 800 or 750 or **it** or 0 | `0x050E0C` idle_target_state_table_floors |
| `0x0D64F4` | f32 | 750 | same | [8930] = **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D64F8` | f32 | 750 | same | [8938] = **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D64FC` | f32 | 750 | same | 10000 > **it**<br>[8938] = max(([8938] - **it**), 0)<br>returns max(([8938] - **it**), 0) | `0x052644` idle_air_learn_permit<br>`0x050E0C` idle_target_state_table_floors |
| `0x0D6500` | f32 | 650 | same | **it** > [6624] | `0x051558` idle_target_low_battery_8944 |
| `0x0D6504` | f32 | 0 | same | near(**it**, 0, +-0.195312) = 0<br>[8954] = **it** | `0x052644` idle_air_learn_permit<br>`0x05149A` |
| `0x0D6508` | f32 | 800 | same | [8954] = max(([8954] - **it**), 0)<br>returns 0x0299AC() or max(([8954] - **it**), 0) | `0x05149A` |
| `0x0D650C` | f32 | 12800 | same | [8958] = **it** | `0x0516B0` |
| `0x0D6510` | f32 | 12800 | same | [8958] = **it** | `0x0516B0` |
| `0x0D6514` | f32 | 12800 | same | [8958] = **it** | `0x0516B0` |
| `0x0D6518` | f32 | 0 | same | [8934] = 0 or **it** or 0 | `0x0518BE` |
| `0x0D651C` | f32 | 0 | same | [8934] = 0 or 0 or **it** | `0x0518BE` |
| `0x0D6520` | f32 | 100 | same | [8948] = **it** or 100 or 100 or 100 | `0x0518FC` idle_target_offset_8948 |
| `0x0D6524` | f32 | 100 | same | [8948] = 100 or **it** or 100 or 100 | `0x0518FC` idle_target_offset_8948 |
| `0x0D6528` | f32 | 100 | same | [8948] = 100 or 100 or **it** or 100 | `0x0518FC` idle_target_offset_8948 |
| `0x0D652C` | f32 | 100 | same | [8948] = 100 or 100 or 100 or **it** | `0x0518FC` idle_target_offset_8948 |
| `0x0D6538` | f32 | 0 | same | [89A4] = limit([42FC], **it** to 760) | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D653C` | f32 | 760 | same | [89A4] = limit([42FC], 0 to **it**) | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6540` | f32 | 20 | same | **it** > \|[89A0] - [89A4]\| | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6544` | f32 | 0.125 | same | [89A8] = 1 or **it** | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6548` | f32 | 1 | same | [89A8] = **it** or 0.125 | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D654C` | f32 | 0.25 | same | [89AC] = smooth([6624], [89AC], **it**)<br>returns \|[89A0] - [89A4]\| or smooth([6624], [89AC], **it**) | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6550` | f32 | 40 | same | [89B0] = max(([89AC] - **it**), 0)<br>returns max(([89AC] - **it**), 0) | `0x051BCE` idle_speed_aim_path |
| `0x0D6554` | f32 | -30 | same | **it** > [89F0] | `0x051BCE` idle_speed_aim_path |
| `0x0D6558` | f32 | 0.984 | same | [89B4] = **it** | `0x051BCE` idle_speed_aim_path |
| `0x0D655C` | f32 | 0.875 | same | [89B4] = **it** | `0x051BCE` idle_speed_aim_path |
| `0x0D6560` | f32 | 0 | same | [89B8] = limit(([89C4] + [89A0]), **it** to 760)<br>returns limit(([89C4] + [89A0]), **it** to 760) | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6564` | f32 | 760 | same | [89B8] = limit(([89C4] + [89A0]), 0 to **it**)<br>returns limit(([89C4] + [89A0]), 0 to **it**) | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6568` | f32 | 1 | same | [89F8] = ((([89B8] - [61FC]) * 1) + (([89B8] - [61FC]) / **it**) * ([6624] / 60))<br>(0 + [89C0] * **it**)<br>limit(([89C4] + [89A0]) or (0 + [89C0] * **it**), 0 to 760) | `0x051EF4` idle_feedback_candidate_and_tracking<br>`0x051D70` idle_wanted_manifold_pressure |
| `0x0D656C` | f32 | 0 | same | (**it** + [89C0] * 1)<br>limit(([89C4] + [89A0]) or (**it** + [89C0] * 1), 0 to 760) | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6570` | f32 | 8.84635 | same | [89CC] = limit(((((([89B8] - [89A0]) - ([89A0] - [89FC])) * **it**) / 1000) * [89D4]), -150 to 150) | `0x051E34` idle_air_terms_from_pressure |
| `0x0D6574` | f32 | 1000 | same | [89CC] = limit(((((([89B8] - [89A0]) - ([89A0] - [89FC])) * 8.84635) / **it**) * [89D4]), -150 to 150) | `0x051E34` idle_air_terms_from_pressure |
| `0x0D6578` | f32 | 0.1 | same | [89D0] = limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * **it**) / 32768) * [89D4]), -150 to 150)<br>returns limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * **it**) / 32768) * [89D4]), -150 to 150) | `0x051E34` idle_air_terms_from_pressure |
| `0x0D657C` | f32 | 32768 | same | [89D0] = limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * 0.1) / **it**) * [89D4]), -150 to 150)<br>returns limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * 0.1) / **it**) * [89D4]), -150 to 150) | `0x051E34` idle_air_terms_from_pressure |
| `0x0D6580` | f32 | 1 | same | [89F8] = ((([89B8] - [61FC]) * **it**) + (([89B8] - [61FC]) / 1) * ([6624] / 60)) | `0x051EF4` idle_feedback_candidate_and_tracking |
| `0x0D6584` | f32 | 0.05 | same | [89DC] = limit(([8998] - [899C]), -**it** to **it**) | `0x051EF4` idle_feedback_candidate_and_tracking |
| `0x0D6588` | f32 | 300 | same | **it** > [65FC] | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D658C` | f32 | 10 | same | ([6628] + **it**) > [6624] | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6590` | f32 | 10 | same | **it** > [89F8]<br>max(**it**, 0) or max(**it**, -[8AE4]) > [89E0]<br>[89E4] > [89E0] or max(**it**, 0) or max(**it**, -[8AE4]) | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6594` | f32 | 2 | same | **it** > [65FC] | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D6598` | f32 | 4 | same | **it** > [65FC] | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D659C` | f32 | -50 | same | -50 or **it** > [6634] | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D65A0` | f32 | -50 | same | **it** or -50 > [6634] | `0x052084` idle_feedback_term_limiter_8998 |
| `0x0D65A4` | f32 | 70 | same | **it** > [6350] | `0x052644` idle_air_learn_permit |
| `0x0D65A8` | f32 | -35.2 | same | **it** > ([6624] - [895C]) | `0x052644` idle_air_learn_permit |
| `0x0D65AC` | f32 | 35.2 | same | **it** > ([6624] - [895C]) | `0x052644` idle_air_learn_permit |
| `0x0D65B0` | f32 | -0.05 | same | **it** > [73D8] | `0x052644` idle_air_learn_permit |
| `0x0D65B4` | f32 | 0.05 | same | **it** > [73D8] | `0x052644` idle_air_learn_permit |
| `0x0D65B8` | f32 | 0.001 | same | **it** > [8434] | `0x052644` idle_air_learn_permit |
| `0x0D65BC` | f32 | 0.1 | same | **it** > \|[87A4] - 0\| | `0x052644` idle_air_learn_permit |
| `0x0D65C0` | f32 | -40 | same | **it** > [6354] | `0x052BCE` idle_air_learn_cells |
| `0x0D65C4` | f32 | 0 | same | [87A0] > **it** | `0x052644` idle_air_learn_permit |
| `0x0D65C8` | f32 | 0.1 | same | **it** > [8998] | `0x052BCE` idle_air_learn_cells |
| `0x0D65CC` | f32 | -0.1 | same | **it** > [8998] | `0x052BCE` idle_air_learn_cells |
| `0x0D65D0` | f32 | 0.08 | same | ([8A1C] + **it**) or [8A1C] or ([8A1C] - 0.08) or (? + **it**) > -1 or -0.6<br>1 > ([8A1C] + **it**) or [8A1C] or ([8A1C] - 0.08)<br>[8A1C] = -1 or 1 or ([8A1C] + **it**) | `0x052BCE` idle_air_learn_cells |
| `0x0D65D4` | f32 | 0.08 | same | ([8A1C] + 0.08) or [8A1C] or ([8A1C] - **it**) or (? + 0.08) > -1 or -0.6<br>1 > ([8A1C] + 0.08) or [8A1C] or ([8A1C] - **it**) | `0x052BCE` idle_air_learn_cells |
| `0x0D65D8` | f32 | -0.6 | same | ? > -1 or **it** or -0.6 or -1 | `0x052BCE` idle_air_learn_cells |
| `0x0D65DC` | f32 | 0.6 | same | 1 or **it** or 6 or 1 > ? | `0x052BCE` idle_air_learn_cells |
| `0x0D65E8` | f32 | -0.6 | same | ? > -1 or -0.6 or **it** or -1 | `0x052BCE` idle_air_learn_cells |
| `0x0D65EC` | f32 | 6 | same | 1 or 0.6 or **it** or 1 > ? | `0x052BCE` idle_air_learn_cells |
| `0x0D65F8` | f32 | -1 | same | ? > -1 or -0.6 or -0.6 or **it** | `0x052BCE` idle_air_learn_cells |
| `0x0D6600` | f32 | -1 | same | ? > **it** or -0.6 or -0.6 or -1<br>[8A1C] = **it** or 1 or ([8A1C] + 0.08)<br>[3428] = **it** or 1 or ([8A1C] + 0.08) | `0x052BCE` idle_air_learn_cells |
| `0x0D6604` | f32 | 1 | same | 1 or 0.6 or 6 or **it** > ? | `0x052BCE` idle_air_learn_cells |
| `0x0D660C` | f32 | 1 | same | **it** or 0.6 or 6 or 1 > ?<br>[8A1C] = -1 or **it** or ([8A1C] + 0.08)<br>[3428] = -1 or **it** or ([8A1C] + 0.08) | `0x052BCE` idle_air_learn_cells |
| `0x0D6620` | f32 | 2000 | same | **it** > [6624] | `0x052F80` air_term_8A40_step |
| `0x0D6624` | f32 | 70 | same | **it** > [6350] | `0x052F80` air_term_8A40_step |
| `0x0D6628` | f32 | 1.5 | same | [8A40] = **it** or 0 | `0x052F80` air_term_8A40_step |
| `0x0D662C` | f32 | 0 | same | [8A40] = 1.5 or **it** | `0x052F80` air_term_8A40_step |
| `0x0D6630` | f32 | 6 | same | **it** > [65FC] | `0x052F80` air_term_8A40_step |
| `0x0D6634` | f32 | 0.012 | same | [8A40] = max(([8A40] - **it**), 0) | `0x052F80` air_term_8A40_step |
| `0x0D6638` | f32 | 100 | same | [8A50] = max(([8A50] - **it**), [8A4C])<br>returns max(([8A50] - **it**), [8A4C]) | `0x0530E4` air_term_8A50_follow |
| `0x0D663C` | f32 | 300 | same | 300 or **it** > [65FC] | `0x053124` idle_air_target_offset |
| `0x0D6640` | f32 | 300 | same | **it** or 300 > [65FC] | `0x053124` idle_air_target_offset |
| `0x0D6644` | f32 | 10000 | same | **it** > ([8964] - [8924]) | `0x052644` idle_air_learn_permit |
| `0x0D6648` | f32 | 40 | same | **it** > [6350] | `0x053248` steering_air_request |
| `0x0D664C` | f32 | 1500 | same | **it** > [6624]<br>(**it** + 50) > [6624] | `0x053248` steering_air_request |
| `0x0D6650` | f32 | 0 | same | **it** or 0 > [6624] | `0x053248` steering_air_request |
| `0x0D6654` | f32 | 0 | same | 0 or **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6658` | f32 | 300 | same | **it** > [65FC] | `0x053248` steering_air_request |
| `0x0D665C` | f32 | -100 | same | **it** > [6634] | `0x053248` steering_air_request |
| `0x0D6660` | f32 | 0 | same | **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6664` | f32 | 0 | same | **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6668` | f32 | 100 | same | **it** > [65FC] | `0x053248` steering_air_request |
| `0x0D666C` | f32 | 100 | same | **it** > [6634] | `0x053248` steering_air_request |
| `0x0D6670` | f32 | 0 | same | **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6674` | f32 | 500 | same | **it** > [6624] | `0x05336A` idle_air_steering |
| `0x0D6678` | f32 | 1 | same | [8A60] = ([8A70] + **it**) or [8A70] or 0 | `0x05336A` idle_air_steering |
| `0x0D667C` | f32 | 0.8 | same | [8A70] = 0.8 or **it** | `0x05336A` idle_air_steering |
| `0x0D6680` | f32 | 0.8 | same | [8A70] = **it** or 0.8 | `0x05336A` idle_air_steering |
| `0x0D6684` | f32 | 400 | same | **it** > [6898] | `0x05336A` idle_air_steering |
| `0x0D6688` | f32 | 0 | same | [8A64] = **it** | `0x0533DE` |
| `0x0D668C` | f32 | 0 | same | [8A64] = max(([8A64] - **it**), 0) | `0x0533DE` |
| `0x0D6690` | f32 | 0 | same | [65FC] > **it** | `0x053498` idle_air_steering_edge_8A6C |
| `0x0D6694` | f32 | 119 | same | **it** > [6350] | `0x053498` idle_air_steering_edge_8A6C |
| `0x0D6698` | f32 | 118 | same | **it** > [6350] | `0x053498` idle_air_steering_edge_8A6C |
| `0x0D669C` | f32 | 10000 | same | \|[895C] - [6624]\| > **it** | `0x053498` idle_air_steering_edge_8A6C |
| `0x0D66A0` | f32 | 0 | same | [8A6C] = **it** or 0 | `0x053498` idle_air_steering_edge_8A6C |
| `0x0D66A4` | f32 | 12800 | same | **it** > ([8A84] - [8A88]) | `0x05363A` |
| `0x0D66A8` | f32 | 12700 | same | **it** > ([8A84] - [8A88]) | `0x05363A` |
| `0x0D66AC` | f32 | 500 | same | **it** > [5E5C] | `0x05363A` |
| `0x0D66B0` | f32 | 300 | same | **it** > [65FC] | `0x0536BC` idle_air_in_gear_at |
| `0x0D66B4` | f32 | 0 | same | [8A84] > ([8AB0] - **it**) | `0x0536BC` idle_air_in_gear_at |
| `0x0D66B8` | f32 | 0 | same | ([8AB4] - **it**) > [8A84] | `0x0536BC` idle_air_in_gear_at |
| `0x0D66BC` | f32 | 0 | same | [8A98] = min(([8A98] + 0), **it**)<br>returns min(([8A98] + 0), **it**) | `0x05390A` |
| `0x0D66C0` | f32 | 0 | same | [8A98] = min(([8A98] + **it**), 0)<br>returns min(([8A98] + **it**), 0) | `0x05390A` |
| `0x0D66C4` | f32 | 0 | same | [8A98] = max(([8A98] - **it**), 0) | `0x05390A` |
| `0x0D66C8` | f32 | 10000 | same | **it** > [6624]<br>(**it** + 50) > [6624] | `0x0539C8` idle_air_electric_load |
| `0x0D66CC` | f32 | 0.6 | same | [8AC4] = (min(((([8AC8] + [8ACC]) + [8AD0]) + [8AC0]), **it**) + [8ADC])<br>returns (min(((([8AC8] + [8ACC]) + [8AD0]) + [8AC0]), **it**) + [8ADC]) | `0x0539C8` idle_air_electric_load |
| `0x0D66D0` | f32 | 0.17 | same | [8AC8] = **it** or 0 | `0x0539C8` idle_air_electric_load |
| `0x0D66D4` | f32 | 0.18 | same | [8ACC] = **it** or 0 | `0x0539C8` idle_air_electric_load |
| `0x0D66D8` | f32 | 0.25 | same | [8AD0] = **it** or 0 | `0x0539C8` idle_air_electric_load |
| `0x0D66DC` | f32 | 100 | same | [8AD8] = max(([8AD8] - **it**), 0) | `0x053A76` idle_air_8E46 |
| `0x0D66E0` | f32 | 4 | same | **it** or 4 > [65FC] | `0x053AF8` idle_air_fans |
| `0x0D66E4` | f32 | 4 | same | 4 or **it** > [65FC] | `0x053AF8` idle_air_fans |
| `0x0D66E8` | f32 | 0.06 | same | [8AC0] = **it** | `0x053AF8` idle_air_fans |
| `0x0D66EC` | f32 | 0.3 | same | [8AC0] = **it** | `0x053AF8` idle_air_fans |
| `0x0D66F0` | f32 | 0.5 | same | [8AFC] = smooth([8B00], [8AFC], **it**)<br>returns table 0AF058 or smooth([8B00], [8AFC], **it**) | `0x053ED8` idle_air_timing_term |
| `0x0D66F4` | f32 | 0.0625 | same | [8AFC] = smooth([8B00], [8AFC], **it**) | `0x053ED8` idle_air_timing_term |
| `0x0D66F8` | f32 | 1 | same | [8B0C] = **it** or 1 or 1 or 1 or 1 | `0x053ED8` idle_air_timing_term |
| `0x0D66FC` | f32 | 1 | same | [8B0C] = 1 or 1 or **it** or 1 or 1 | `0x053ED8` idle_air_timing_term |
| `0x0D6700` | f32 | 1 | same | [8B0C] = 1 or 1 or 1 or **it** or 1 | `0x053ED8` idle_air_timing_term |
| `0x0D6704` | f32 | 1 | same | [8B0C] = 1 or 1 or 1 or 1 or **it** | `0x053ED8` idle_air_timing_term |
| `0x0D670C` | f32 | 0.005 | same | [8B5C] = max(([8B5C] - **it**), [8BB4]) | `0x054852` idle_air_speed_sag_term |
| `0x0D6710` | f32 | 0.01 | same | [8B5C] = max(([8B5C] - **it**), 0) | `0x054852` idle_air_speed_sag_term |
| `0x0D6714` | f32 | 1 | same | [8B5C] = max(([8B5C] - **it**), 0) | `0x054852` idle_air_speed_sag_term |
| `0x0D6718` | f32 | 0.7 | same | [8B50] = max((([8BA4] - [8BB0]) + [8BA8] * **it**), [8B54]) | `0x054852` idle_air_speed_sag_term |
| `0x0D671C` | f32 | 2 | same | (([8BA4] - [8BB0]) + [8BA8] * 0.7 or **it**) | `0x054852` idle_air_speed_sag_term |
| `0x0D6720` | f32 | 4 | same | [65FC] > **it** | `0x054852` idle_air_speed_sag_term |
| `0x0D6724` | f32 | 5 | same | [65FC] > **it** | `0x054852` idle_air_speed_sag_term |
| `0x0D6728` | f32 | 60 | same | **it** > [6350] | `0x054B18` anti_stall_enable_8BA1 |
| `0x0D672C` | f32 | 55 | same | **it** > [6350] | `0x054B18` anti_stall_enable_8BA1 |
| `0x0D6730` | f32 | 1 | same | [8BBC] = max(([8B60] - **it**), 0)<br>returns max(([8B60] - **it**), 0) | `0x054CA2` anti_stall_air_calc |
| `0x0D6734` | f32 | 0.4 | same | ([8B60] - 1 or **it**)<br>max(([8B60] - 1) or ([8B60] - 1 or **it**), 0) | `0x054CA2` anti_stall_air_calc |
| `0x0D6738` | f32 | -100 | same | [6624] > ([8B8C] + **it**) | `0x054CA2` anti_stall_air_calc |
| `0x0D673C` | f32 | 100 | same | [6624] > ([8B8C] + **it**) | `0x054CA2` anti_stall_air_calc |
| `0x0D6740` | f32 | 0.003 | same | [8B6C] = smooth([8B68], [8B6C], **it**) | `0x054CA2` anti_stall_air_calc |
| `0x0D6744` | f32 | 0.25 | same | [8B7C] = smooth([6624], [8B7C], **it**) | `0x054BB8` rpm_lag_8B7C |
| `0x0D6748` | f32 | 0.5 | same | [8B80] = smooth([6624], [8B80], **it**)<br>returns smooth([6624], [8B80], **it**) | `0x0549FA` rpm_step_change_8B88 |
| `0x0D674C` | f32 | 1 | same | [8B8C] = min(([8B8C] + **it**), [895C])<br>returns min([8B8C], [8BC8]) or min(([8B8C] + **it**), [895C]) | `0x054BF2` idle_target_ramp_8B8C |
| `0x0D6750` | f32 | 100 | same | **it** > ([8B9C] - [8B90]) | `0x054F36` anti_stall_air_store |
| `0x0D6754` | f32 | 2 | same | [8BBC] > **it** | `0x054F36` anti_stall_air_store |
| `0x0D6758` | f32 | 0 | same | [8B60] = ([8BBC] * **it**) or [8BBC] | `0x054F36` anti_stall_air_store |
| `0x0D675C` | f32 | 0.5 | same | [8B90] = smooth([4130], [8B90], **it**)<br>returns smooth([4130], [8B90], **it**) | `0x054F18` battery_lag_8B90 |
| `0x0D6760` | f32 | -1 | same | [8BF4] = limit(([8BF4] + [8C0C]), **it** to 5)<br>returns limit(([8BF4] + [8C0C]), **it** to 5) | `0x0553C4` air_term_8BF4_carry_over |
| `0x0D6764` | f32 | 5 | same | [8BF4] = limit(([8BF4] + [8C0C]), -1 to **it**)<br>returns limit(([8BF4] + [8C0C]), -1 to **it**) | `0x0553C4` air_term_8BF4_carry_over |
| `0x0D6768` | f32 | 0.036 | same | [8C20] = min(([8C20] + **it**), [8C24])<br>returns min(([8C20] + **it**), [8C24]) | `0x0556A0` subtracted_air_term_8C20 |
| `0x0D676C` | f32 | 0.008 | same | [8C20] = max(([8C20] - **it**), 0) | `0x0556A0` subtracted_air_term_8C20 |
| `0x0D6770` | f32 | 4 | same | **it** > [65FC] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6774` | f32 | 2 | same | **it** > [65FC] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6778` | f32 | 15 | same | **it** > [65FC] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D677C` | f32 | 55 | same | **it** > [6350] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6780` | f32 | 60 | same | **it** > [6350] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6788` | f32 | 0.002 | same | [8C30] = ([8C30] + **it**) | `0x0558AC` idle_air_subtract_parts |
| `0x0D678C` | f32 | 0.002 | same | [8C30] = ([8C30] - **it**) | `0x0558AC` idle_air_subtract_parts |
| `0x0D6790` | f32 | 1 | same | **it** > \|[8C20] - [8C24]\| | `0x0558AC` idle_air_subtract_parts |
| `0x0D6794` | f32 | 4.4 | same | hysteresis([6228], (**it** + [20F4]), 0.122) = 1<br>[8C94] = ? | `0x055D10` throttle_rundown_target |
| `0x0D6798` | f32 | 0.122 | same | hysteresis([6228], (4.4 + [20F4]), **it**) = 1<br>[8C94] = ? | `0x055D10` throttle_rundown_target |
| `0x0D679C` | f32 | 20 | same | **it** > [6350] | `0x055D10` throttle_rundown_target |
| `0x0D67A0` | f32 | 2 | same | [8C88] = **it** | `0x055D10` throttle_rundown_target |
| `0x0D67A4` | f32 | 0 | same | [8C88] = max(([8C88] - **it**), table 0AEEE4)<br>returns max(table 0AEEE4, 2) or max(([8C88] - **it**), table 0AEEE4) | `0x055D10` throttle_rundown_target |
| `0x0D67A8` | f32 | 0.47 | same | [8C88] = max(([8C88] - **it**), table 0AEEE4) | `0x055D10` throttle_rundown_target |
| `0x0D67AC` | f32 | 2 | same | [8C88] = max(table 0AEEE4, **it**)<br>returns max(table 0AEEE4, **it**) or max(([8C88] - 0), table 0AEEE4) | `0x055D10` throttle_rundown_target |
| `0x0D67B0` | f32 | 550 | same | [6624] > **it** | `0x055E5E` throttle_rundown_slow_enough |
| `0x0D67B4` | f32 | 600 | same | ([895C] + **it**) > [6624] | `0x05408C` air_term_8B14 |
| `0x0D67B8` | f32 | 40 | same | **it** > [6350] | `0x05408C` air_term_8B14 |
| `0x0D67BC` | f32 | 4.8 | same | **it** > [64D8] | `0x05408C` air_term_8B14 |
| `0x0D67C0` | f32 | 10 | same | **it** > [65FC] | `0x05408C` air_term_8B14 |
| `0x0D67C4` | f32 | 0 | same | [8B14] = table 0AEF04 or max(([8B14] - **it**), 0)<br>returns table 0AEF04 or max(([8B14] - **it**), 0) | `0x05408C` air_term_8B14 |
| `0x0D86FC` | u16 | 15 | same | [67EA] >= (**it** + [8D9C]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D86FE` | u16 | 61 | same | [67EA] >= (**it** + [8D9C]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8700` | u16 | 63999 | same | [67EA] >= (**it** + [8D9C]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8704` | f32 | 11 | same | **it** > [4130] | `0x057FCC` rear_o2_heater_duty |
| `0x0D8708` | f32 | 15.9 | same | **it** > [4130] | `0x057FCC` rear_o2_heater_duty |
| `0x0D870C` | f32 | 8000 | same | **it** > [6624] | `0x057FCC` rear_o2_heater_duty |
| `0x0D8710` | f32 | -15 | same | **it** > [6350] | `0x057FCC` rear_o2_heater_duty |
| `0x0D8714` | f32 | 0.03 | same | [63F8] > ([8D84] + **it**) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8718` | f32 | 0 | same | [6354] > **it** | `0x057FCC` rear_o2_heater_duty |
| `0x0D871C` | f32 | 5 | same | **it** or 5 > ([218C] - [6354]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8720` | f32 | 5 | same | 5 or **it** > ([218C] - [6354]) | `0x057FCC` rear_o2_heater_duty |

## Cells in the list

| Cell | Project name |
|---|---|
| `[20F4]` | plate_offset_record_20F4 |
| `[2150]` | throttle_spring_rest |
| `[218C]` | coolant_at_engine_stop_2 |
| `[3428]` | idle_air_cell_base |
| `[345C]` | learned_idle_air_record |
| `[3464]` | idle_air_average |
| `[346C]` |  |
| `[4130]` | battery_voltage |
| `[42FC]` | manifold_pressure_4ms |
| `[5E5C]` |  |
| `[5E70]` |  |
| `[61FC]` | manifold_pressure_mean |
| `[6228]` | throttle_pos_main_unit |
| `[624A]` | throttle_pos_feedback_count |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_temp_70_on_fault |
| `[63B0]` | battery_voltage_lag |
| `[63C4]` | mass_airflow_gps |
| `[63F8]` | engine_load |
| `[64D8]` | accel_pedal |
| `[6598]` | supply_volts_4034 |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6628]` | rpm_lag_k03125_capped |
| `[6634]` | rpm_change |
| `[67EA]` |  |
| `[67EC]` | passes_since_crank_67EC |
| `[6898]` | atm_pressure_current |
| `[73D8]` |  |
| `[842C]` | final_plate_target |
| `[8434]` | plate_target_pedal_copy |
| `[8798]` | idle_air_plate |
| `[87A0]` | idle_air_demand_clamped |
| `[87A4]` |  |
| `[87F0]` |  |
| `[87F4]` |  |
| `[87FC]` |  |
| `[8824]` |  |
| `[88F4]` | min_idle_air_slewed |
| `[88F8]` | min_idle_air_target |
| `[8900]` |  |
| `[890C]` | idle_target_plus_margin |
| `[8912]` |  |
| `[891A]` |  |
| `[8920]` | idle_target_base |
| `[8924]` |  |
| `[8930]` |  |
| `[8934]` |  |
| `[8938]` |  |
| `[893C]` | idle_floor_max |
| `[8940]` |  |
| `[8944]` | idle_target_low_battery |
| `[8948]` | idle_target_offset |
| `[894C]` |  |
| `[8954]` |  |
| `[8958]` |  |
| `[895C]` | idle_speed_target_final |
| `[8960]` | idle_adjust_rpm |
| `[8964]` |  |
| `[897C]` |  |
| `[897E]` | calls_since_8991_step |
| `[8980]` |  |
| `[8982]` |  |
| `[8984]` |  |
| `[8986]` |  |
| `[8988]` |  |
| `[898A]` |  |
| `[898C]` |  |
| `[898E]` |  |
| `[8998]` | idle_feedback_air_term |
| `[899C]` | idle_feedback_tracking_state |
| `[89A0]` | idle_map_steady |
| `[89A4]` |  |
| `[89A8]` |  |
| `[89AC]` | rpm_or_fast_lag_89AC |
| `[89B0]` | idle_speed_aim |
| `[89B4]` |  |
| `[89B8]` | idle_wanted_map |
| `[89C0]` |  |
| `[89C4]` | idle_map_correction |
| `[89CC]` | idle_air_fill_term |
| `[89D0]` | idle_air_engine_term |
| `[89D4]` |  |
| `[89DC]` |  |
| `[89E0]` | idle_feedback_lower_limit |
| `[89E4]` |  |
| `[89F0]` |  |
| `[89F8]` | idle_feedback_candidate |
| `[89FC]` |  |
| `[8A00]` | idle_feedback_pass_counters |
| `[8A02]` |  |
| `[8A04]` |  |
| `[8A06]` |  |
| `[8A08]` |  |
| `[8A0A]` |  |
| `[8A0C]` |  |
| `[8A1C]` | idle_air_learn_cold |
| `[8A26]` |  |
| `[8A28]` |  |
| `[8A2A]` |  |
| `[8A2C]` |  |
| `[8A2E]` |  |
| `[8A30]` |  |
| `[8A32]` |  |
| `[8A40]` |  |
| `[8A44]` |  |
| `[8A46]` |  |
| `[8A4C]` |  |
| `[8A50]` |  |
| `[8A60]` |  |
| `[8A64]` |  |
| `[8A6C]` | idle_air_steering_edge |
| `[8A70]` |  |
| `[8A76]` |  |
| `[8A78]` |  |
| `[8A7A]` |  |
| `[8A7C]` |  |
| `[8A84]` | at_rpm_slip_cell |
| `[8A88]` |  |
| `[8A98]` |  |
| `[8A9E]` |  |
| `[8AB0]` |  |
| `[8AB4]` |  |
| `[8AC0]` | idle_air_fan_part |
| `[8AC4]` |  |
| `[8AC8]` |  |
| `[8ACC]` |  |
| `[8AD0]` |  |
| `[8AD8]` |  |
| `[8ADC]` |  |
| `[8AE4]` |  |
| `[8AF4]` |  |
| `[8AF6]` |  |
| `[8AFC]` | idle_air_timing_term_8AFC |
| `[8B00]` |  |
| `[8B0C]` |  |
| `[8B14]` |  |
| `[8B20]` |  |
| `[8B24]` |  |
| `[8B2C]` |  |
| `[8B30]` | idle_air_drift_correction_8B30 |
| `[8B34]` |  |
| `[8B38]` |  |
| `[8B3C]` |  |
| `[8B40]` |  |
| `[8B4A]` |  |
| `[8B4C]` |  |
| `[8B50]` | pullaway_rpm_line |
| `[8B54]` | pullaway_line_lowest |
| `[8B5C]` | idle_air_speed_sag_term_8B5C |
| `[8B60]` | anti_stall_air_8B60 |
| `[8B68]` |  |
| `[8B6C]` |  |
| `[8B7C]` | rpm_lag_8B7C |
| `[8B80]` | rpm_smoothed_8B80 |
| `[8B8C]` | idle_target_ramped |
| `[8B90]` | battery_lag_8B90 |
| `[8B9C]` | battery_max2_8B9C |
| `[8BA0]` |  |
| `[8BA4]` |  |
| `[8BA8]` |  |
| `[8BB0]` | pullaway_line_margin |
| `[8BB4]` | pullaway_air_raw |
| `[8BBC]` | anti_stall_air_raw |
| `[8BC8]` |  |
| `[8BCC]` | pullaway_steps |
| `[8BCE]` | accel_released_count |
| `[8BDC]` |  |
| `[8BE4]` |  |
| `[8BEE]` |  |
| `[8BF4]` |  |
| `[8C0C]` |  |
| `[8C14]` | idle_air_plate_floor |
| `[8C1C]` |  |
| `[8C20]` | idle_air_subtracted |
| `[8C24]` |  |
| `[8C30]` |  |
| `[8C64]` |  |
| `[8C6C]` |  |
| `[8C70]` |  |
| `[8C7C]` | throttle_press_shut_position |
| `[8C80]` |  |
| `[8C82]` |  |
| `[8C88]` | throttle_rundown_opening |
| `[8C90]` |  |
| `[8C92]` |  |
| `[8C94]` |  |
| `[8C98]` | passes_with_65A9_on |
| `[8C9A]` | passes_with_65A9_off |
| `[8C9C]` | ecu_test_step |
| `[8C9E]` |  |
| `[8CAF]` | rundown_motor_pushing |
| `[8CB0]` |  |
| `[8CC8]` |  |
| `[8CD2]` |  |
| `[8CD4]` |  |
| `[8CF0]` | pedal_fault_plate |
| `[8CF4]` |  |
| `[8CF8]` |  |
| `[8D18]` |  |
| `[8D1A]` |  |
| `[8D1E]` |  |
| `[8D22]` | servo_p_gain_hold |
| `[8D24]` |  |
| `[8D26]` |  |
| `[8D32]` |  |
| `[8D36]` |  |
| `[8D3A]` | servo_output |
| `[8D3C]` | throttle_target_ticks |
| `[8D3E]` |  |
| `[8D40]` |  |
| `[8D44]` |  |
| `[8D48]` |  |
| `[8D4C]` | servo_duty_percent |
| `[8D5C]` |  |
| `[8D60]` |  |
| `[8D62]` |  |
| `[8D84]` |  |
| `[8D9C]` |  |
