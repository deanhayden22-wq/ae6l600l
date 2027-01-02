# Numbers no definition names: Throttle, idle speed, requested torque

423 single numbers read by the code at `0x050000`..`0x057FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow; "or ?" at the end: on another path something else is stored there.
* "[cell] = **it**" can be a store or the question "is it equal?"; both are written alike.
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

| Address | Name | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|---|
| `0x0C303B` | throttle_steady_on_stop_limit | u8 | 4 | same | **it** > 5 | `0x05668E` throttle_steady_on_stop |
| `0x0C32FC` | throttle_steady_on_stop_plate_position_now_stop_limit_low | f32 | 0.2441 | same | **it** > \|[8CB0] - ?\| | `0x05668E` throttle_steady_on_stop |
| `0x0D614C` | idle_plate_floor_limit | u8 | 90 | same | **it** = 90 | `0x0554EC` idle_plate_floor_calc |
| `0x0D614D` | throttle_phase_wait_stop_limit | u8 | 0 | same | **it** = 0 | `0x0567F6` throttle_phase_wait_stop |
| `0x0D614E` | throttle_phase_learn_stop_limit_low | u8 | 0 | same | **it** = 0 | `0x0568D8` throttle_phase_learn_stop |
| `0x0D614F` | throttle_phase_learn_stop_limit_high | u8 | 255 | same | **it** = 0 | `0x0568D8` throttle_phase_learn_stop |
| `0x0D6150` | throttle_phase_test_run_limit | u8 | 0 | same | **it** = 0 | `0x05698A` throttle_phase_test_run |
| `0x0D6151` | ecu_test_step_count_limit_1 | u8 | 90 | same | **it** = 0 | `0x056220` ecu_test_step_count |
| `0x0D6152` | throttle_test_windows_limit | u8 | 90 | same | **it** = 90 | `0x056430` throttle_test_windows |
| `0x0D6153` | throttle_tests_allowed_limit_1 | u8 | 255 | same | **it** = 0 | `0x056502` throttle_tests_allowed |
| `0x0D6154` | throttle_tests_allowed_limit_2 | u8 | 0 | same | **it** = 0 | `0x056502` throttle_tests_allowed |
| `0x0D6155` | throttle_tests_allowed_limit_3 | u8 | 0 | same | **it** = 0 | `0x056502` throttle_tests_allowed |
| `0x0D6177` | second_chip_restart_key_on_limit | u8 | 1 | same | **it** = 1<br>returns **it** | `0x056CB4` second_chip_restart_key_on |
| `0x0D6178` | second_chip_restart_limit | u8 | 0 | same | **it** = 1 | `0x056CDE` second_chip_restart_update |
| `0x0D6179` | throttle_servo_pass_throttle_passes_on_target_limit | u8 | 11 | same | [8D62] > **it** | `0x056FB0` throttle_servo_pass |
| `0x0D617A` | throttle_i_limit | u8 | 0 | same | **it** = 0 | `0x05755A` throttle_i_update |
| `0x0D617D` | idle_feedback_term_limiter_limit_1 | u8 | 1 | same | **it** = 0 | `0x052084` idle_feedback_term_limiter |
| `0x0D617E` | min_idle_air_target_and_slew_limit | u8 | 90 | same | **it** = 90 | `0x050720` min_idle_air_target_and_slew |
| `0x0D617F` | idle_feedback_enable_limit_1 | u8 | 0 | same | **it** = 0 | `0x050A5A` idle_feedback_enable |
| `0x0D6180` | idle_feedback_enable_limit_2 | u8 | 0 | same | **it** = 0 | `0x050A5A` idle_feedback_enable |
| `0x0D6181` | idle_wanted_manifold_pressure_limit | u8 | 0 | same | **it** = 0 | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6182` | idle_feedback_candidate_and_tracking_limit | u8 | 0 | same | **it** = 0 | `0x051EF4` idle_feedback_candidate_and_tracking |
| `0x0D6183` | idle_feedback_term_limiter_limit_2 | u8 | 1 | same | **it** = 0 | `0x052084` idle_feedback_term_limiter |
| `0x0D6184` | idle_air_timing_term_limit | u8 | 90 | same | **it** = 90 | `0x053ED8` idle_air_timing_term |
| `0x0D6185` | idle_air_speed_sag_term_pullaway_steps_limit | u8 | 8 | same | [8BCC] >= **it** | `0x054852` idle_air_speed_sag_term |
| `0x0D6186` | anti_stall_limit | u8 | 1 | same | **it** = 1 | `0x054B18` anti_stall_permit |
| `0x0D6187` | idle_target_ramp_anti_stall_key_on_mark_limit | u8 | 125 | same | [8BA0] > **it** | `0x054BF2` idle_target_ramp_step |
| `0x0D6188` | throttle_rundown_target_limit | u8 | 1 | same | **it** = 1 | `0x055D10` throttle_rundown_target |
| `0x0D6189` | idle_air_rpm_falls_term_limit | u8 | 0 | same | **it** = 0 | `0x05408C` idle_air_rpm_falls_term |
| `0x0D618A` | throttle_position_filter_gain_now | u16 | 2883 | same | ([8D18] * **it**) >= 0<br>argument r4 of 0x0BDD5A: ([624A] * **it**)<br>([624A] * **it**) | `0x05703C` throttle_position_filter<br>`0x056ED4` throttle_filter_preset |
| `0x0D618C` | throttle_observer_start_argument | u16 | 61288 | same | argument r5 of 0x0BE654: ?<br>shll16 of **it** | `0x056ED4` throttle_filter_preset |
| `0x0D618E` | throttle_control_reset_throttle_integrator_value | u16 | 0 | same | [8D48] = **it**<br>[8D32] = **it**<br>[8D48] = 0x0BDD5A() or **it** | `0x056E78` throttle_control_reset<br>`0x056ED4` throttle_filter_preset<br>`0x05755A` throttle_i_update |
| `0x0D6190` | throttle_position_filter_own_last_factor | u16 | 63317 | same | ([8D1A] * **it**) >= 0 | `0x05703C` throttle_position_filter |
| `0x0D6192` | throttle_position_filter_gain_before | u16 | 62850 | same | ([8D1A] * **it**) >= 0 | `0x05703C` throttle_position_filter |
| `0x0D6194` | throttle_gains_settled_argument_1 | u16 | 768 | same | argument r4 of 0x0BDD1C: (**it** + 32768)<br>(**it** + 32768) | `0x0571A4` throttle_gains_settled |
| `0x0D6196` | throttle_gains_settled_argument_2 | u16 | 1280 | same | argument r4 of 0x0BDD1C: (**it** + 32768)<br>(**it** + 32768) | `0x0571A4` throttle_gains_settled |
| `0x0D6198` | throttle_control_reset_servo_p_gain_hold_value | u16 | 768 | same | [8D22] = **it**<br>[8D26] = **it** | `0x056E78` throttle_control_reset |
| `0x0D619A` | throttle_control_reset_throttle_gain_i_held_value | u16 | 1280 | same | [8D24] = **it**<br>[8D44] = **it**<br>[8D44] = (0x0BDD1C() - 32768) or **it** | `0x056E78` throttle_control_reset<br>`0x0571A4` throttle_gains_settled |
| `0x0D619C` | throttle_gains_scaled_servo_p_gain_hold_factor | u16 | 230 | same | (**it** * [8D22]) >= 0<br>? >= 32767<br>32767 or ? > [8D1E] | `0x05721E` throttle_gains_scaled |
| `0x0D619E` | throttle_gains_scaled_throttle_gain_i_held_factor | u16 | 282 | same | (**it** * [8D24]) >= 0<br>? > ? | `0x05721E` throttle_gains_scaled |
| `0x0D61A0` | throttle_p_and_i_input_servo_output_limit_low | u16 | 2048 | same | [8D3A] >= **it** | `0x0572FE` throttle_p_and_i_input |
| `0x0D61A2` | throttle_p_and_i_input_servo_output_limit_high | u16 | 63488 | same | [8D3A] > **it** | `0x0572FE` throttle_p_and_i_input |
| `0x0D61A4` | throttle_i_step_help_throttle_integrator_value_1 | u16 | 0 | same | [8D48] = **it** or 0<br>returns **it** or [8D60] or 0 or 0 or [8D48] or ? | `0x057492` throttle_i_drop_at_rest |
| `0x0D61A6` | throttle_i_step_help_throttle_integrator_value_2 | u16 | 0 | same | [8D48] = 0 or **it**<br>returns 0 or [8D60] or 0 or **it** or [8D48] or ? | `0x057492` throttle_i_drop_at_rest |
| `0x0D61A8` | throttle_i_throttle_motor_i_plus_kick_value | u16 | 0 | same | [8D32] = **it** | `0x05755A` throttle_i_update |
| `0x0D61AA` | throttle_i_base_filter_limit_1 | u16 | 240 | same | **it** = ?<br>(([8D48] * **it**) + ([8D32] * 240)) >= 0 | `0x05763E` throttle_i_term_8D34 |
| `0x0D61AC` | throttle_i_base_filter_limit_2 | u16 | 240 | same | **it** = ?<br>(([8D48] * 240) + ([8D32] * **it**)) >= 0 | `0x05763E` throttle_i_term_8D34 |
| `0x0D61AE` | throttle_friction_reset_throttle_motor_friction_value_1 | u16 | 0 | same | [8D36] = **it**<br>returns **it** | `0x057738` throttle_friction_term_8D36 |
| `0x0D61B0` | throttle_friction_reset_throttle_motor_friction_value_2 | u16 | 0 | same | [8D36] = **it**<br>returns **it** | `0x057738` throttle_friction_term_8D36 |
| `0x0D61B2` | idle_target_low_battery_passes_since_low_battery_limit | u16 | 37500 | same | [8986] > **it** | `0x051558` idle_floors_battery_and_start |
| `0x0D61B4` | idle_target_low_battery_run_passes_limit | u16 | 1250 | same | [67EC] >= **it** | `0x051558` idle_floors_battery_and_start |
| `0x0D61B6` | idle_target_low_battery_under_12v_passes_limit | u16 | 1250 | same | [8982] >= **it** | `0x051558` idle_floors_battery_and_start |
| `0x0D61B8` | idle_target_low_battery_under_11v5_passes_limit | u16 | 1250 | same | [8984] >= **it** | `0x051558` idle_floors_battery_and_start |
| `0x0D61BA` | idle_air_drift_sample_drift_steady_idle_passes_limit | u16 | 60 | same | [8B4C] >= **it** | `0x054640` idle_air_drift_sample |
| `0x0D61BC` | idle_air_drift_sample_run_passes_limit | u16 | 937 | same | [67EC] >= **it** | `0x054640` idle_air_drift_sample |
| `0x0D61BE` | idle_air_learn_idle_load_switches_still_limit | u16 | 125 | same | [8A2C] >= **it**<br>[8B4A] >= **it** | `0x052644` idle_air_learn_permit<br>`0x054260` idle_air_drift_correction |
| `0x0D61C0` | learned_idle_air_record_idle_air_average_count_limit | u16 | 100 | same | [346C] > **it** | `0x055062` learned_idle_air_record_update |
| `0x0D61C2` | idle_air_average_learn_run_passes_limit | u16 | 7500 | same | [67EC] >= **it** | `0x0550EE` idle_air_average_learn |
| `0x0D61C4` | throttle_press_shut_target_press_shut_far_passes_limit | u16 | 1 | same | [8C80] >= **it** | `0x055BD8` throttle_press_shut_target |
| `0x0D61C6` | throttle_press_shut_target_press_shut_near_passes_limit | u16 | 1 | same | [8C82] >= **it** | `0x055BD8` throttle_press_shut_target |
| `0x0D61C8` | key_off_passes_count_passes_with_off_limit | u16 | 6 | same | [8C9A] >= **it** | `0x055F62` key_off_passes_count |
| `0x0D61CA` | second_reader_three_bytes_passes_with_off_limit | u16 | 1875 | same | [8C9A] > **it** | `0x0567A6` second_reader_three_bytes |
| `0x0D61CC` | throttle_phase_wait_stop_passes_with_off_limit | u16 | 375 | same | [8C9A] >= **it** | `0x0567F6` throttle_phase_wait_stop |
| `0x0D61CE` | throttle_phase_learn_stop_passes_with_off_limit | u16 | 625 | same | [8C9A] >= **it**<br>[8C98] >= **it**<br>[8C98] > (**it** + 1225) | `0x0568D8` throttle_phase_learn_stop<br>`0x05698A` throttle_phase_test_run |
| `0x0D61D0` | ecu_test_step_count_spring_test_still_at_40_limit | u16 | 4 | same | [8CD2] > **it** | `0x056220` ecu_test_step_count |
| `0x0D61D2` | ecu_test_step_count_spring_test_good_passes_limit | u16 | 4 | same | [8CD4] > **it** | `0x056220` ecu_test_step_count |
| `0x0D61D4` | throttle_test_windows_ecu_test_limit_1 | u16 | 38 | same | [8C9C] >= **it** | `0x056430` throttle_test_windows |
| `0x0D61D6` | throttle_test_windows_ecu_test_limit_2 | u16 | 50 | same | [8C9C] >= **it**<br>[8C9C] = **it** | `0x056430` throttle_test_windows<br>`0x056BB8` throttle_spring_test_target |
| `0x0D61D8` | ecu_test_step_count_limit_2 | u16 | 225 | same | **it** >= 2<br>[8C9C] >= (**it** + -2) or 0<br>[8C9C] >= **it** | `0x056220` ecu_test_step_count<br>`0x056430` throttle_test_windows |
| `0x0D61DA` | ecu_test_step_count_limit_3 | u16 | 425 | same | **it** >= 2<br>[8C9C] >= (**it** + -2) or 0<br>[8C9C] >= **it** | `0x056220` ecu_test_step_count<br>`0x056430` throttle_test_windows |
| `0x0D61DC` | throttle_test_windows_ecu_test_limit_3 | u16 | 425 | same | [8C9C] >= **it** | `0x056430` throttle_test_windows |
| `0x0D61DE` | throttle_spring_test_target_ecu_test_limit | u16 | 425 | same | [8C9C] >= **it**<br>[8C9C] = **it** | `0x056BB8` throttle_spring_test_target<br>`0x056CDE` second_chip_restart_update |
| `0x0D61E0` | throttle_driver_off_set_ecu_test_limit | u16 | 427 | same | [8C9C] >= **it** | `0x056DB8` throttle_driver_off_set |
| `0x0D61E2` | throttle_test_windows_ecu_test_limit_4 | u16 | 446 | same | [8C9C] >= **it** | `0x056430` throttle_test_windows |
| `0x0D61E4` | throttle_motor_supply_drive_ecu_test_limit | u16 | 446 | same | [8C9C] >= **it** | `0x0563D8` throttle_motor_supply_drive |
| `0x0D61E6` | ecu_test_step_count_limit_4 | u16 | 1211 | same | **it** >= 2<br>[8C9C] >= (**it** + -2) or 0<br>[8C9C] = (225 + -2) or ([8C9C] + 1) or (425 + -2) or 0 or (**it** + -2) | `0x056220` ecu_test_step_count |
| `0x0D61E8` | key_off_work_open_flag_ecu_test_limit | u16 | 1225 | same | [8C9C] >= **it**<br>[8C98] > (625 + **it**) | `0x0565A2` key_off_work_open_flag<br>`0x05698A` throttle_phase_test_run |
| `0x0D61EA` | throttle_tests_allowed_passes_with_on_limit | u16 | 0 | same | [8C98] >= **it** | `0x056502` throttle_tests_allowed |
| `0x0D61EC` | key_off_work_open_flag_passes_with_off_limit | u16 | 2000 | same | [8C9A] >= **it** | `0x0565A2` key_off_work_open_flag |
| `0x0D61EE` | throttle_steady_on_stop_found_passes_limit | u16 | 10 | same | [8CC8] >= **it** | `0x05668E` throttle_steady_on_stop |
| `0x0D61F0` | throttle_rundown_motor_pushing_run_down_motor_full_passes_limit | u16 | 5 | same | [8C9E] >= **it**<br>[8CAF] = ? | `0x056762` throttle_rundown_motor_pushing |
| `0x0D61F2` | pedal_fault_plate_target_passes_since_pedal_fault_limit | u16 | 63 | same | [8CF4] > **it** | `0x056B02` pedal_fault_plate_target |
| `0x0D61FA` | throttle_target_quantize_limit | u16 | 16 | same | 0x0BDD88() > **it**<br>argument r6 of 0x0571A4: **it**<br>argument r6 of 0x05721E: **it** | `0x056F40` throttle_target_quantize<br>`0x05776A` throttle_control_step |
| `0x0D61FC` | throttle_control_throttle_time_since_kick_step_up | u16 | 1311 | same | [8D3E] = 0 or ([8D3E] + **it**) | `0x05776A` throttle_control_step |
| `0x0D61FE` | throttle_i_step_help_throttle_target_step_size_limit | u16 | 10 | same | [8D5C] > **it** | `0x057492` throttle_i_drop_at_rest |
| `0x0D6200` | throttle_i_step_help_throttle_target_ticks_margin_1 | u16 | 5 | same | [8D3C] > ([8D60] + **it**) | `0x057492` throttle_i_drop_at_rest |
| `0x0D6202` | throttle_i_step_help_throttle_target_ticks_margin_2 | u16 | 5 | same | [8D3C] >= ([8D60] - **it**) | `0x057492` throttle_i_drop_at_rest |
| `0x0D6204` | throttle_command_by_voltage_argument | u16 | 2048 | same | argument r6 of 0x0BDD5A: ?<br>neg of **it**<br>swap.w of **it** | `0x0577E6` throttle_command_by_voltage |
| `0x0D6206` | throttle_command_limit_high | u16 | 1828 | same | 0x0BDD88() > **it** | `0x05783C` throttle_command_limit |
| `0x0D6208` | throttle_command_limit_low | u16 | 20 | same | 0x0BDD88() >= **it** | `0x05783C` throttle_command_limit |
| `0x0D620A` | throttle_command_limit_throttle_command_limited_value_high | u16 | 2048 | same | [8D40] = **it** or 0 or 0x0BDD88() | `0x05783C` throttle_command_limit |
| `0x0D620C` | throttle_command_limit_throttle_command_limited_value_low | u16 | 0 | same | [8D40] = 2048 or **it** or 0x0BDD88() | `0x05783C` throttle_command_limit |
| `0x0D6216` | idle_feedback_enable_passes_since_overrun_cut_value | u16 | 8 | same | [891A] = **it** | `0x050A5A` idle_feedback_enable |
| `0x0D6218` | min_idle_air_target_and_slew_idle_work_countdown_value | u16 | 8 | same | [8912] = **it**<br>[8912] = ([8912] + -1) or **it** | `0x050720` min_idle_air_target_and_slew<br>`0x050A5A` idle_feedback_enable |
| `0x0D621A` | idle_feedback_enable_run_passes_limit | u16 | 256 | same | [67EC] > **it** | `0x050A5A` idle_feedback_enable |
| `0x0D621C` | idle_target_state_table_floors_run_passes_limit | u16 | 625 | same | [67EC] >= **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D621E` | idle_target_state_table_floors_ac_pressure_switch_passes_limit | u16 | 0 | same | [8980] >= **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6220` | idle_target_state_table_floors_calls_since_limit | u16 | 3516 | same | [897E] > **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6222` | idle_floor1_window_counter_battery_weak_with_ac_passes_limit | u16 | 5 | same | [898A] >= **it** | `0x051A50` idle_floor1_window_counter |
| `0x0D6224` | idle_target_state_table_floors_radiator_fan_passes_limit | u16 | 0 | same | [898E] >= **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6226` | idle_target_state_table_floors_passes_since_steering_air_limit_1 | u16 | 24 | same | [897C] > **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D6228` | idle_target_state_table_floors_passes_since_steering_air_limit_2 | u16 | 24 | same | [897C] > **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D622A` | idle_target_by_cams_cam_off_rest_passes_limit | u16 | 375 | same | [898C] >= **it** | `0x051400` idle_target_by_cams_calc |
| `0x0D622C` | idle_target_low_battery_passes_since_start_speed_limit | u16 | 94 | same | [8988] >= **it** | `0x051558` idle_floors_battery_and_start |
| `0x0D622E` | idle_feedback_term_limiter_idle_feedback_pass_counters_limit | u16 | 25 | same | [8A00] > **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D6230` | idle_feedback_term_limiter_steering_switch_on_passes_limit | u16 | 25 | same | [8A02] > **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D6232` | idle_feedback_term_limiter_passes_since_overrun_cut_limit | u16 | 124 | same | [8A0C] > **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D6234` | idle_feedback_term_limiter_in_gear_passes_limit | u16 | 128 | same | [8A08] > **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D6236` | idle_feedback_term_limiter_limit_3 | u16 | 0 | same | **it** = 0<br>[8A0A] > **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D6238` | idle_feedback_term_limiter_limit_4 | u16 | 0 | same | **it** = 0<br>[8A06] > **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D623A` | idle_feedback_term_limiter_limit_5 | u16 | 0 | same | **it** = 0<br>[8A04] > **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D623C` | idle_feedback_term_limiter_run_passes_limit | u16 | 125 | same | [67EC] >= **it** | `0x052084` idle_feedback_term_limiter |
| `0x0D623E` | idle_air_learn_idle_learn_condition_passes_limit | u16 | 125 | same | [8A26] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6240` | idle_air_learn_passes_since_wheel_turned_limit | u16 | 0 | same | [8A2E] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6242` | idle_air_learn_neutral_switch_still_passes_limit_1 | u16 | 0 | same | [8A30] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6244` | idle_air_learn_neutral_switch_still_passes_limit_2 | u16 | 0 | same | [8A30] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6246` | idle_air_learn_idle_learn_condition_2_limit | u16 | 8192 | same | [8A32] >= **it** | `0x052644` idle_air_learn_permit |
| `0x0D6248` | idle_air_learn_cells_idle_learn_up_passes_limit | u16 | 250 | same | [8A28] >= **it**<br>[8A2A] >= **it**<br>[8BEE] >= **it** | `0x052BCE` idle_air_learn_cells<br>`0x0550EE` idle_air_average_learn |
| `0x0D624A` | steering_air_run_passes_limit | u16 | 250 | same | [67EC] >= **it** | `0x052F80` steering_air_step |
| `0x0D624C` | steering_air_passes_since_steering_on_limit | u16 | 125 | same | [8A46] >= **it** | `0x052F80` steering_air_step |
| `0x0D624E` | steering_air_steering_pump_on_passes_limit | u16 | 38 | same | [8A44] >= **it** | `0x052F80` steering_air_step |
| `0x0D6250` | steering_air_request_steering_rpm_drop_passes_limit | u16 | 0 | same | [8A76] >= **it** | `0x053248` steering_air_request |
| `0x0D6252` | steering_air_request_passes_since_wheel_far_limit | u16 | 0 | same | [8A78] >= **it** | `0x053248` steering_air_request |
| `0x0D6254` | idle_air_steering_passes_under_500_rpm_limit | u16 | 6 | same | [8A7A] >= **it** | `0x05336A` idle_air_steering |
| `0x0D6256` | steering_edge_air_zero_steering_on_passes_left_value | u16 | 4 | same | [8A7C] = **it** | `0x053498` steering_edge_air_zero |
| `0x0D6258` | at_gear_air_passes_since_neutral_left_limit | u16 | 0 | same | [8A9E] > **it** | `0x05363A` at_gear_air_permit |
| `0x0D625A` | idle_air_in_gear_at_run_passes_limit | u16 | 250 | same | [67EC] > **it** | `0x0536BC` idle_air_in_gear_at |
| `0x0D625C` | after_start_air_warm_fade_after_start_fade_passes_warm_limit_1 | u16 | 4 | same | [8AF4] >= **it** or 4<br>[8AF6] >= **it** or 4 | `0x053C7E` after_start_air_warm_fade<br>`0x053D78` after_start_air_fade |
| `0x0D625E` | after_start_air_warm_fade_after_start_fade_passes_warm_limit_2 | u16 | 4 | same | [8AF4] >= 4 or **it**<br>[8AF6] >= 4 or **it** | `0x053C7E` after_start_air_warm_fade<br>`0x053D78` after_start_air_fade |
| `0x0D6260` | anti_stall_air_run_passes_limit | u16 | 625 | same | [67EC] >= **it** | `0x054CA2` anti_stall_air_calc |
| `0x0D6262` | anti_stall_air_accel_released_count_limit | u16 | 250 | same | [8BCE] >= **it** | `0x054CA2` anti_stall_air_calc |
| `0x0D6264` | throttle_rundown_target_run_down_step_passes_1_limit | u16 | 1 | same | [8C90] >= **it** | `0x055D10` throttle_rundown_target |
| `0x0D6266` | throttle_rundown_target_run_down_step_passes_2_limit | u16 | 1 | same | [8C92] >= **it** | `0x055D10` throttle_rundown_target |
| `0x0D6268` | idle_air_rpm_falls_term_run_passes_limit | u16 | 625 | same | [67EC] >= **it** | `0x05408C` idle_air_rpm_falls_term |
| `0x0D6270` | idle_target_low_battery_value | f32 | 800 | same | [8944] = **it** | `0x051558` idle_floors_battery_and_start |
| `0x0D6274` | idle_target_low_battery_idle_low_battery_line_value | f32 | 12 | same | [894C] = **it** | `0x051558` idle_floors_battery_and_start |
| `0x0D627C` | idle_target_low_battery_limit | f32 | 11.5 | same | **it** > [4130] | `0x051558` idle_floors_battery_and_start |
| `0x0D6280` | idle_target_final_gearbox_value_zero_number | f32 | 1000 | same | min([5E70], **it**)<br>max((((min(max([8920], [893C]), [8958]) + [8960]) - [8934]) - [8948]), min([5E70], **it**)) | `0x0517A0` idle_target_final |
| `0x0D6284` | idle_air_drift_sample_airflow_limit_high | f32 | 10 | same | [63C4] > **it** | `0x054640` idle_air_drift_sample |
| `0x0D6288` | idle_air_drift_sample_airflow_limit_low | f32 | 1.8 | same | **it** > [63C4] | `0x054640` idle_air_drift_sample |
| `0x0D628C` | idle_air_drift_sample_coolant_limit | f32 | -30 | same | **it** > [6350] | `0x054640` idle_air_drift_sample |
| `0x0D6290` | idle_air_drift_sample_rpm_limit | f32 | 3000 | same | [6624] > **it** | `0x054640` idle_air_drift_sample |
| `0x0D6294` | idle_air_drift_sample_plate_target_pedal_copy_limit | f32 | 0.001 | same | **it** > [8434] | `0x054640` idle_air_drift_sample |
| `0x0D6298` | idle_air_drift_sample_idle_air_wanted_change_limit | f32 | 0.1 | same | **it** > \|[87A4] - 0\| | `0x054640` idle_air_drift_sample |
| `0x0D629C` | idle_air_drift_sample_drift_air_meter_steady_smoothing | f32 | 0.25 | same | [8B20] = smooth([63C4], [8B20], **it**) | `0x054640` idle_air_drift_sample |
| `0x0D62A0` | idle_air_drift_sample_drift_air_asked_steady_factor | f32 | 1 | same | [8B24] = max(smooth(([87A0] + -[8A1C] * **it**), [8B24], 0.25), 0)<br>returns max(smooth(([87A0] + -[8A1C] * **it**), [8B24], 0.25), 0) or ? | `0x054640` idle_air_drift_sample |
| `0x0D62A4` | idle_air_drift_sample_drift_air_asked_steady_smoothing | f32 | 0.25 | same | [8B24] = max(smooth(([87A0] + -[8A1C] * 1), [8B24], **it**), 0)<br>returns max(smooth(([87A0] + -[8A1C] * 1), [8B24], **it**), 0) or ? | `0x054640` idle_air_drift_sample |
| `0x0D62A8` | idle_air_drift_reference_idle_feedback_air_term_limit | f32 | 0.1 | same | **it** > [8998] | `0x05456E` idle_air_drift_reference |
| `0x0D62AC` | idle_air_drift_correction_drift_error_limit_1 | f32 | -0.5 | same | [8B38] > **it** | `0x054260` idle_air_drift_correction |
| `0x0D62B0` | idle_air_drift_correction_drift_error_limit_2 | f32 | 0.3 | same | **it** > [8B38] | `0x054260` idle_air_drift_correction |
| `0x0D62B4` | idle_air_drift_correction_idle_air_drift_added_limit_low | f32 | -1.25 | same | [8B30] > **it** | `0x054260` idle_air_drift_correction |
| `0x0D62B8` | idle_air_drift_correction_idle_air_drift_added_limit_high | f32 | 0.7 | same | **it** > [8B30] | `0x054260` idle_air_drift_correction |
| `0x0D62BC` | idle_air_drift_correction_drift_slow_part_step_up_1 | f32 | 0.0008 | same | [8B2C] = limit(([8B2C] + **it**), [8B3C] to 1.8) or ? | `0x054260` idle_air_drift_correction |
| `0x0D62C0` | idle_air_drift_correction_drift_slow_part_step_up_2 | f32 | 0.0002 | same | ([8B2C] + **it**)<br>min(([8B2C] + **it**), 0) | `0x054260` idle_air_drift_correction |
| `0x0D62C4` | idle_air_drift_correction_drift_slow_part_step_down_1 | f32 | 0.0008 | same | ([8B2C] - **it**)<br>limit(([8B2C] + 0.0008) or ([8B2C] - **it**), [8B3C] to 1.8) | `0x054260` idle_air_drift_correction |
| `0x0D62C8` | idle_air_drift_correction_drift_slow_part_step_down_2 | f32 | 0.0002 | same | ([8B2C] - **it**)<br>max(([8B2C] - **it**), 0) | `0x054260` idle_air_drift_correction |
| `0x0D62CC` | idle_air_drift_correction_drift_slow_part_ceiling | f32 | 1.8 | same | [8B2C] = limit(([8B2C] + 0.0008), [8B3C] to **it**) or ? | `0x054260` idle_air_drift_correction |
| `0x0D62D0` | idle_air_drift_correction_drift_slow_part_low_limit_value_high | f32 | 0 | same | [8B3C] = **it** | `0x054260` idle_air_drift_correction |
| `0x0D62D4` | idle_air_drift_correction_drift_slow_part_low_limit_value_low | f32 | -1.8 | same | [8B3C] = **it** | `0x054260` idle_air_drift_correction |
| `0x0D62D8` | idle_air_drift_correction_drift_error_limit_3 | f32 | -0.5 | same | [8B38] > **it** | `0x054260` idle_air_drift_correction |
| `0x0D62DC` | idle_air_drift_correction_drift_error_limit_4 | f32 | 0.5 | same | **it** > [8B38]<br>[8B34] = limit(max((([8B38] - **it**) * 1), [8B34]), [8B40] to 0.5) or ? | `0x054260` idle_air_drift_correction |
| `0x0D62E0` | idle_air_drift_correction_drift_quick_part_factor | f32 | 1 | same | [8B34] = limit(max((([8B38] - 0.5) * **it**), [8B34]), [8B40] to 0.5) or ? | `0x054260` idle_air_drift_correction |
| `0x0D62E4` | idle_air_drift_correction_drift_quick_part_step_up | f32 | 0.0002 | same | min(([8B34] + **it**), 0)<br>([8B34] + **it**) | `0x054260` idle_air_drift_correction |
| `0x0D62E8` | idle_air_drift_correction_drift_quick_part_step_down | f32 | 0.0002 | same | max(([8B34] - **it**), 0)<br>([8B34] - **it**) | `0x054260` idle_air_drift_correction |
| `0x0D62EC` | idle_air_drift_correction_idle_drift_fast_low_value_1 | f32 | 0 | same | [8B40] = **it** or 0 | `0x054260` idle_air_drift_correction |
| `0x0D62F0` | idle_air_drift_correction_idle_drift_fast_low_value_2 | f32 | 0 | same | [8B40] = 0 or **it** | `0x054260` idle_air_drift_correction |
| `0x0D62F4` | idle_air_drift_correction_drift_quick_part_ceiling | f32 | 0.5 | same | [8B34] = limit(max((([8B38] - 0.5) * 1), [8B34]), [8B40] to **it**) or ? | `0x054260` idle_air_drift_correction |
| `0x0D62F8` | learned_idle_air_record_idle_air_average_limit_high | f32 | 0.1 | same | **it** > [3464] | `0x055062` learned_idle_air_record_update |
| `0x0D62FC` | learned_idle_air_record_idle_air_average_limit_low | f32 | -0.1 | same | [3464] > **it** | `0x055062` learned_idle_air_record_update |
| `0x0D6300` | learned_idle_air_record_step_up | f32 | 0.07 | same | ([345C] + **it**)<br>limit([3464] or ([345C] + **it**) or ([345C] - 0.04), 0 to 6) | `0x055062` learned_idle_air_record_update |
| `0x0D6304` | learned_idle_air_record_step_down | f32 | 0.04 | same | ([345C] - **it**)<br>limit([3464] or ([345C] + 0.07) or ([345C] - **it**), 0 to 6) | `0x055062` learned_idle_air_record_update |
| `0x0D6308` | learned_idle_air_record_floor | f32 | 0 | same | [345C] = limit([3464], **it** to 6) or ? | `0x055062` learned_idle_air_record_update |
| `0x0D630C` | learned_idle_air_record_ceiling | f32 | 6 | same | [345C] = limit([3464], 0 to **it**) or ? | `0x055062` learned_idle_air_record_update |
| `0x0D6310` | idle_air_average_learn_start_coolant_limit | f32 | -40 | same | **it** > [6354] | `0x0550EE` idle_air_average_learn |
| `0x0D6314` | idle_air_average_learn_coolant_limit | f32 | 80 | same | **it** > [6350] | `0x0550EE` idle_air_average_learn |
| `0x0D6318` | idle_air_average_learn_idle_air_average_gear_part_value_1 | f32 | 0.2 | same | [8BE4] = **it** or 0 or 0 | `0x0550EE` idle_air_average_learn |
| `0x0D631C` | idle_air_average_learn_idle_air_average_gear_part_value_2 | f32 | 0 | same | [8BE4] = 0.2 or **it** or 0 | `0x0550EE` idle_air_average_learn |
| `0x0D6320` | idle_air_average_learn_idle_air_average_gear_part_value_3 | f32 | 0 | same | [8BE4] = 0.2 or 0 or **it** | `0x0550EE` idle_air_average_learn |
| `0x0D6324` | speed_warmth_term_limit | f32 | 50 | same | **it** > [65FC] | `0x0552CE` speed_warmth_term |
| `0x0D6328` | learned_idle_air_start_idle_speed_history_value | f32 | 100 | same | [8BDC] = **it**<br>[8BDC] = limit(**it**, 0 to 170) or ? | `0x054FC4` learned_idle_air_start<br>`0x0552CE` speed_warmth_term |
| `0x0D632C` | speed_warmth_term_idle_speed_history_ceiling | f32 | 170 | same | [8BDC] = limit(100, 0 to **it**) or ? | `0x0552CE` speed_warmth_term |
| `0x0D6330` | idle_plate_floor_idle_air_plate_floor_ceiling | f32 | 6.5 | same | [8C14] = min([8C1C], **it**)<br>returns min([8C1C], **it**) or ? | `0x0554EC` idle_plate_floor_calc |
| `0x0D6334` | torque_cap_feedback_outside_cap_minus_torque_limit_low | f32 | 0 | same | **it** > [8C6C] | `0x055A74` torque_cap_feedback |
| `0x0D6338` | torque_cap_feedback_outside_cap_minus_torque_limit_high | f32 | 3 | same | **it** > [8C6C] | `0x055A74` torque_cap_feedback |
| `0x0D633C` | torque_cap_feedback_torque_cap_feedback_i_floor | f32 | -150 | same | [8C64] = limit((-0.6 + [8C64]), **it** to 150) or ?<br>returns limit((-0.6 + [8C64]), **it** to 150) or ? | `0x055A74` torque_cap_feedback |
| `0x0D6340` | torque_cap_feedback_torque_cap_feedback_i_ceiling | f32 | 150 | same | [8C64] = limit((-0.6 + [8C64]), -150 to **it**) or ?<br>returns limit((-0.6 + [8C64]), -150 to **it**) or ? | `0x055A74` torque_cap_feedback |
| `0x0D6344` | torque_cap_feedback_torque_cap_feedback_i_value | f32 | -0.6 | same | [8C64] = limit((**it** + [8C64]), -150 to 150) or ?<br>returns limit((**it** + [8C64]), -150 to 150) or ? | `0x055A74` torque_cap_feedback |
| `0x0D6348` | torque_cap_feedback_torque_cap_feedback_i_step_up | f32 | 0.6 | same | ([8C64] + **it**)<br>limit((-0.6 + [8C64]) or ([8C64] + **it**), -150 to 150) | `0x055A74` torque_cap_feedback |
| `0x0D634C` | torque_cap_falling_fast_torque_cap_fall_per_pass_limit | f32 | 10.4 | same | [8C70] > **it** | `0x055B24` torque_cap_falling_fast_check |
| `0x0D6350` | throttle_press_shut_target_throttle_sensor_offset_kept_margin_1 | f32 | 8.776 | same | ([20F4] + **it**) > [6228]<br>[8C7C] = ([20F4] + **it**) | `0x055BD8` throttle_press_shut_target |
| `0x0D6354` | throttle_press_shut_target_throttle_sensor_offset_kept_margin_2 | f32 | 10.776 | same | ([20F4] + **it**) > [6228]<br>(([20F4] + **it**) - 0.1221) > [6228]<br>[8C7C] = min((([20F4] + **it**) - 0.1221), ([842C] + [20F4])) | `0x055BD8` throttle_press_shut_target |
| `0x0D6358` | throttle_press_shut_target_throttle_sensor_offset_kept_margin_3 | f32 | 0.1221 | same | (([20F4] + 10.776) - **it**) > [6228]<br>[8C7C] = min((([20F4] + 10.776) - **it**), ([842C] + [20F4])) | `0x055BD8` throttle_press_shut_target |
| `0x0D635C` | throttle_press_shut_target_throttle_press_shut_position_floor | f32 | 0 | same | [8C7C] = max(([8C7C] - 0), **it**) or ? | `0x055BD8` throttle_press_shut_target |
| `0x0D6360` | throttle_press_shut_target_throttle_press_shut_position_step_down_1 | f32 | 0 | same | [8C7C] = max(([8C7C] - **it**), 0) or ? | `0x055BD8` throttle_press_shut_target |
| `0x0D6364` | throttle_press_shut_target_throttle_press_shut_position_step_down_2 | f32 | 0.4 | same | ([8C7C] - **it**)<br>max(([8C7C] - 0) or [8C7C] or ([8C7C] - **it**), 0) | `0x055BD8` throttle_press_shut_target |
| `0x0D6368` | throttle_phase_wait_stop_rpm_limit_low | f32 | 100 | same | **it** > [6624] | `0x0567F6` throttle_phase_wait_stop |
| `0x0D636C` | throttle_phase_wait_stop_rpm_limit_high | f32 | 8100 | same | **it** > [6624] | `0x0567F6` throttle_phase_wait_stop |
| `0x0D6370` | throttle_keyoff_phases_rpm_limit | f32 | 300 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x05604E` throttle_keyoff_phases |
| `0x0D6374` | throttle_keyoff_phases_rpm_margin | f32 | 100 | same | (300 - **it**) > [6624] | `0x05604E` throttle_keyoff_phases |
| `0x0D6378` | throttle_keyoff_phases_battery_voltage_lag_limit_1 | f32 | 6.2 | same | **it** > [63B0]<br>(**it** - 0.2) > [63B0] | `0x05604E` throttle_keyoff_phases |
| `0x0D637C` | throttle_keyoff_phases_battery_voltage_lag_margin | f32 | 0.2 | same | (6.2 - **it**) > [63B0] | `0x05604E` throttle_keyoff_phases |
| `0x0D6380` | throttle_keyoff_phases_battery_voltage_lag_limit_2 | f32 | 6 | same | **it** > [63B0]<br>**it** > [6598] | `0x05604E` throttle_keyoff_phases<br>`0x056430` throttle_test_windows |
| `0x0D6384` | throttle_keyoff_phases_battery_voltage_lag_limit_3 | f32 | 6.2 | same | **it** > [63B0]<br>**it** > [6598] | `0x05604E` throttle_keyoff_phases<br>`0x056430` throttle_test_windows |
| `0x0D6388` | ecu_test_step_count_throttle_pos_main_unit_limit | f32 | 0.1221 | same | \|[6228] - [8CB0]\| > **it** | `0x056220` ecu_test_step_count |
| `0x0D638C` | throttle_tests_allowed_battery_voltage_lag_limit | f32 | 6 | same | **it** > [63B0] | `0x056502` throttle_tests_allowed |
| `0x0D6390` | throttle_steady_on_stop_servo_duty_percent_limit | f32 | 95 | same | **it** > \|[8D4C] - 0\| | `0x05668E` throttle_steady_on_stop |
| `0x0D6394` | throttle_steady_on_stop_plate_position_now_stop_limit_high | f32 | 0.8 | same | **it** > \|[8CB0] - ?\| | `0x05668E` throttle_steady_on_stop |
| `0x0D6398` | pedal_fault_plate_target_start_step_down | f32 | 0 | same | [8CF0] = ([2150] - **it**)<br>[8CF0] = min(([2150] - **it**), ([8798] + [20F4])) or ?<br>returns min(([2150] - **it**), ([8798] + [20F4])) or ? | `0x056AEC` pedal_fault_plate_target_start<br>`0x056B02` pedal_fault_plate_target |
| `0x0D639C` | pedal_fault_plate_target_step_up | f32 | 0.009 | same | ([8CF0] + **it**)<br>min(([2150] - 0), ([8798] + [20F4]) or ([8CF0] + **it**)) | `0x056B02` pedal_fault_plate_target |
| `0x0D63A0` | throttle_spring_test_target_throttle_spring_test_plate_value_1 | f32 | 7 | same | [8CF8] = **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D63A4` | ecu_test_step_count_throttle_spring_test_plate_limit | f32 | 40 | same | near([8CF8], **it**, +-0.00190735) = 0<br>[8CF8] = min(([8CF8] + 0.25), **it**) or ? | `0x056220` ecu_test_step_count<br>`0x056BB8` throttle_spring_test_target |
| `0x0D63A8` | throttle_spring_test_target_throttle_spring_test_plate_step_up | f32 | 0.25 | same | [8CF8] = min(([8CF8] + **it**), 40) or ? | `0x056BB8` throttle_spring_test_target |
| `0x0D63AC` | throttle_spring_test_target_throttle_spring_test_plate_number | f32 | 1 | same | ([8CF8] + (0.25 or **it**))<br>min(([8CF8] + 0.25) or ([8CF8] + (0.25 or **it**)), 40) | `0x056BB8` throttle_spring_test_target |
| `0x0D63B0` | throttle_spring_test_target_throttle_spring_test_plate_limit | f32 | 18.111 | same | [8CF8] > **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D63B4` | throttle_spring_test_target_throttle_spring_test_plate_value_2 | f32 | 10 | same | [8CF8] = **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D63B8` | throttle_spring_test_target_throttle_spring_test_plate_step_down | f32 | 0.6 | same | [8CF8] = max(([8CF8] - **it**), ([2150] - [20F4])) | `0x056BB8` throttle_spring_test_target |
| `0x0D63BC` | throttle_spring_test_target_throttle_spring_test_plate_value_3 | f32 | 45 | same | [8CF8] = **it** | `0x056BB8` throttle_spring_test_target |
| `0x0D646C` | base_idle_air_choose_value_1 | f32 | 100 | same | [87F4] = [87F0] or **it** or 0.01 or 0.01 | `0x050222` base_idle_air_choose |
| `0x0D6470` | base_idle_air_choose_value_2 | f32 | 0.01 | same | [87F4] = [87F0] or 100 or **it** or 0.01 | `0x050222` base_idle_air_choose |
| `0x0D6474` | base_idle_air_choose_value_3 | f32 | 0.01 | same | [87F4] = [87F0] or 100 or 0.01 or **it** | `0x050222` base_idle_air_choose |
| `0x0D6478` | base_idle_air_choose_speed_limit | f32 | 4 | same | **it** > [65FC] | `0x050222` base_idle_air_choose |
| `0x0D647C` | base_idle_air_choose_margin | f32 | 0.5 | same | ([87FC] + **it**) or (? + **it**) > ?<br>([8824] + **it**) or (? + **it**) > ? | `0x050222` base_idle_air_choose |
| `0x0D6488` | min_idle_air_target_and_slew_min_idle_air_slewed_limit_1 | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... or ? | `0x050720` min_idle_air_target_and_slew |
| `0x0D648C` | min_idle_air_target_and_slew_min_idle_air_slewed_limit_2 | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... or ? | `0x050720` min_idle_air_target_and_slew |
| `0x0D6490` | min_idle_air_target_and_slew_min_idle_air_slewed_limit_3 | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... or ? | `0x050720` min_idle_air_target_and_slew |
| `0x0D6494` | min_idle_air_target_and_slew_min_idle_air_slewed_limit_4 | f32 | 1 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... or ? | `0x050720` min_idle_air_target_and_slew |
| `0x0D6498` | min_idle_air_target_and_slew_min_idle_air_learned_share_value | f32 | 0.5 | same | [8900] = **it** or 1 | `0x050720` min_idle_air_target_and_slew |
| `0x0D649C` | min_idle_air_target_and_slew_coolant_limit | f32 | -40 | same | [6350] > **it** | `0x050720` min_idle_air_target_and_slew |
| `0x0D64A0` | min_idle_air_target_and_slew_min_idle_air_slewed_limit_5 | f32 | 1.2 | same | [88F4] > ...<br>... > [88F4]<br>[88F8] = ... or ? | `0x050720` min_idle_air_target_and_slew |
| `0x0D64AC` | min_idle_air_floor_speed_limit_low | f32 | 10 | same | **it** > [65FC] | `0x0508AA` min_idle_air_floor_calc |
| `0x0D64B0` | min_idle_air_floor_coolant_limit | f32 | 60 | same | **it** > [6350] | `0x0508AA` min_idle_air_floor_calc |
| `0x0D64B4` | min_idle_air_floor_speed_limit_high | f32 | 15 | same | **it** > [65FC] | `0x0508AA` min_idle_air_floor_calc |
| `0x0D64B8` | idle_feedback_enable_idle_speed_target_final_margin | f32 | 700 | same | ([895C] + **it**) > [890C]<br>([895C] + **it**) > [6624]<br>([895C] + **it**) > [89AC] | `0x050A5A` idle_feedback_enable<br>`0x051BCE` idle_speed_aim_path |
| `0x0D64BC` | idle_feedback_enable_idle_air_after_start_limit | f32 | 0.25 | same | **it** > [8AE4] | `0x050A5A` idle_feedback_enable |
| `0x0D64C0` | idle_feedback_enable_limit_3 | f32 | 1 | same | 0 > **it**<br>([895C] + **it**) > [6624] | `0x050A5A` idle_feedback_enable |
| `0x0D64C4` | idle_feedback_enable_limit_4 | f32 | 0 | same | **it** > 1<br>([895C] + **it**) > [6624] | `0x050A5A` idle_feedback_enable |
| `0x0D64C8` | idle_feedback_enable_idle_air_anti_stall_limit | f32 | 100 | same | [8B60] > **it** | `0x050A5A` idle_feedback_enable |
| `0x0D64CC` | idle_target_b_coolant_min | f32 | 119 | same | **it** > [6354] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64D0` | idle_target_state_table_floors_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64D4` | idle_target_state_table_floors_speed_limit_low | f32 | 4 | same | **it** > [65FC] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64D8` | idle_target_state_table_floors_speed_limit_high | f32 | 510 | same | **it** > [65FC] | `0x050E0C` idle_target_state_table_floors |
| `0x0D64E4` | idle_floor1_window_counter_battery_margin | f32 | 0.292 | same | (12.8 - **it**) > [4130] | `0x051A50` idle_floor1_window_counter |
| `0x0D64E8` | idle_target_state_table_floors_idle_floor_battery_or_ac_value_1 | f32 | 800 | same | [8940] = **it** or 750 or 800 or 0 | `0x050E0C` idle_target_state_table_floors |
| `0x0D64EC` | idle_target_state_table_floors_idle_floor_battery_or_ac_value_2 | f32 | 750 | same | [8940] = 800 or **it** or 800 or 0 | `0x050E0C` idle_target_state_table_floors |
| `0x0D64F0` | idle_target_state_table_floors_idle_floor_battery_or_ac_value_3 | f32 | 800 | same | [8940] = 800 or 750 or **it** or 0 | `0x050E0C` idle_target_state_table_floors |
| `0x0D64F4` | idle_target_state_table_floors_idle_floor_electrical_value | f32 | 750 | same | [8930] = **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D64F8` | idle_target_state_table_floors_idle_floor_steering_value | f32 | 750 | same | [8938] = **it** | `0x050E0C` idle_target_state_table_floors |
| `0x0D64FC` | idle_air_learn_limit_high | f32 | 750 | same | 10000 > **it**<br>[8938] = max(([8938] - **it**), 0)<br>returns max(([8938] - **it**), 0) or ? | `0x052644` idle_air_learn_permit<br>`0x050E0C` idle_target_state_table_floors |
| `0x0D6500` | idle_target_low_battery_rpm_limit | f32 | 650 | same | **it** > [6624] | `0x051558` idle_floors_battery_and_start |
| `0x0D6504` | idle_air_learn_limit_low | f32 | 0 | same | near(**it**, 0, +-0.195312) = 0<br>[8954] = **it** | `0x052644` idle_air_learn_permit<br>`0x05149A` idle_floor_7_8954 |
| `0x0D6508` | idle_floor_cams_timer_idle_floor_in_gear_step_down | f32 | 800 | same | [8954] = max(([8954] - **it**), 0)<br>returns 0x0299AC() or max(([8954] - **it**), 0) | `0x05149A` idle_floor_7_8954 |
| `0x0D650C` | idle_target_ceiling_reset_value_1 | f32 | 12800 | same | [8958] = **it** | `0x0516B0` idle_target_ceiling_reset |
| `0x0D6510` | idle_target_ceiling_reset_value_2 | f32 | 12800 | same | [8958] = **it** | `0x0516B0` idle_target_ceiling_reset |
| `0x0D6514` | idle_target_ceiling_reset_value_3 | f32 | 12800 | same | [8958] = **it** | `0x0516B0` idle_target_ceiling_reset |
| `0x0D6518` | idle_offset_for_aircon_idle_target_aircon_offset_value_1 | f32 | 0 | same | [8934] = 0 or **it** or 0 | `0x0518BE` idle_offset_for_aircon |
| `0x0D651C` | idle_offset_for_aircon_idle_target_aircon_offset_value_2 | f32 | 0 | same | [8934] = 0 or 0 or **it** | `0x0518BE` idle_offset_for_aircon |
| `0x0D6520` | idle_target_offset_choose_value_1 | f32 | 100 | same | [8948] = **it** or 100 or 100 or 100 or ? | `0x0518FC` idle_target_offset_choose |
| `0x0D6524` | idle_target_offset_choose_value_2 | f32 | 100 | same | [8948] = 100 or **it** or 100 or 100 or ? | `0x0518FC` idle_target_offset_choose |
| `0x0D6528` | idle_target_offset_choose_value_3 | f32 | 100 | same | [8948] = 100 or 100 or **it** or 100 or ? | `0x0518FC` idle_target_offset_choose |
| `0x0D652C` | idle_target_offset_choose_value_4 | f32 | 100 | same | [8948] = 100 or 100 or 100 or **it** or ? | `0x0518FC` idle_target_offset_choose |
| `0x0D6538` | idle_pressure_and_speed_steady_idle_manifold_pressure_floor | f32 | 0 | same | [89A4] = limit([42FC], **it** to 760) | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D653C` | idle_pressure_and_speed_steady_idle_manifold_pressure_ceiling | f32 | 760 | same | [89A4] = limit([42FC], 0 to **it**) | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6540` | idle_pressure_and_speed_steady_idle_map_steady_limit | f32 | 20 | same | **it** > \|[89A0] - [89A4]\| | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6544` | idle_pressure_and_speed_steady_idle_pressure_filter_weight_value_low | f32 | 0.125 | same | [89A8] = 1 or **it** | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6548` | idle_pressure_and_speed_steady_idle_pressure_filter_weight_value_high | f32 | 1 | same | [89A8] = **it** or 0.125 | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D654C` | idle_pressure_and_speed_steady_idle_feedback_rpm_smoothing | f32 | 0.25 | same | [89AC] = smooth([6624], [89AC], **it**)<br>returns \|[89A0] - [89A4]\| or smooth([6624], [89AC], **it**) or ? | `0x051B06` idle_pressure_and_speed_steady |
| `0x0D6550` | idle_speed_aim_path_step_down | f32 | 40 | same | [89B0] = max(([89AC] - **it**), 0) or ?<br>returns max(([89AC] - **it**), 0) or ? | `0x051BCE` idle_speed_aim_path |
| `0x0D6554` | idle_speed_aim_path_idle_rpm_error_wanted_limit | f32 | -30 | same | **it** > [89F0] | `0x051BCE` idle_speed_aim_path |
| `0x0D6558` | idle_speed_aim_path_idle_wanted_rpm_error_share_value_high | f32 | 0.984 | same | [89B4] = **it** | `0x051BCE` idle_speed_aim_path |
| `0x0D655C` | idle_speed_aim_path_idle_wanted_rpm_error_share_value_low | f32 | 0.875 | same | [89B4] = **it** | `0x051BCE` idle_speed_aim_path |
| `0x0D6560` | idle_wanted_manifold_pressure_idle_wanted_map_floor | f32 | 0 | same | [89B8] = limit(([89C4] + [89A0]), **it** to 760) or ?<br>returns limit(([89C4] + [89A0]), **it** to 760) or ? | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6564` | idle_wanted_manifold_pressure_idle_wanted_map_ceiling | f32 | 760 | same | [89B8] = limit(([89C4] + [89A0]), 0 to **it**) or ?<br>returns limit(([89C4] + [89A0]), 0 to **it**) or ? | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6568` | idle_feedback_candidate_and_tracking_divisor | f32 | 1 | same | [89F8] = ((([89B8] - [61FC]) * 1) + (([89B8] - [61FC]) / **it**) * ([6624] / 60))<br>(0 + [89C0] * **it**)<br>limit(([89C4] + [89A0]) or (0 + [89C0] * **it**), 0 to 760) | `0x051EF4` idle_feedback_candidate_and_tracking<br>`0x051D70` idle_wanted_manifold_pressure |
| `0x0D656C` | idle_wanted_manifold_pressure_idle_air_per_turn_number | f32 | 0 | same | (**it** + [89C0] * 1)<br>limit(([89C4] + [89A0]) or (**it** + [89C0] * 1), 0 to 760) | `0x051D70` idle_wanted_manifold_pressure |
| `0x0D6570` | idle_air_terms_from_pressure_idle_air_fill_term_factor | f32 | 8.84635 | same | [89CC] = limit(((((([89B8] - [89A0]) - ([89A0] - [89FC])) * **it**) / 1000) * [89D4]), -150 to 150) | `0x051E34` idle_air_terms_from_pressure |
| `0x0D6574` | idle_air_terms_from_pressure_idle_air_fill_term_divisor | f32 | 1000 | same | [89CC] = limit(((((([89B8] - [89A0]) - ([89A0] - [89FC])) * 8.84635) / **it**) * [89D4]), -150 to 150) | `0x051E34` idle_air_terms_from_pressure |
| `0x0D6578` | idle_air_terms_from_pressure_idle_air_engine_term_factor | f32 | 0.1 | same | [89D0] = limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * **it**) / 32768) * [89D4]), -150 to 150)<br>returns limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * **it**) / 32768) * [89D4]), -150 to 150) or ? | `0x051E34` idle_air_terms_from_pressure |
| `0x0D657C` | idle_air_terms_from_pressure_idle_air_engine_term_divisor | f32 | 32768 | same | [89D0] = limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * 0.1) / **it**) * [89D4]), -150 to 150)<br>returns limit(((((([89B0] * [89B8]) + -[89AC] * [89A0]) * 0.1) / **it**) * [89D4]), -150 to 150) or ? | `0x051E34` idle_air_terms_from_pressure |
| `0x0D6580` | idle_feedback_candidate_and_tracking_factor | f32 | 1 | same | [89F8] = ((([89B8] - [61FC]) * **it**) + (([89B8] - [61FC]) / 1) * ([6624] / 60)) | `0x051EF4` idle_feedback_candidate_and_tracking |
| `0x0D6584` | idle_feedback_candidate_and_tracking_idle_feedback_minus_slow_ceiling | f32 | 0.05 | same | [89DC] = limit(([8998] - [899C]), -**it** to **it**) | `0x051EF4` idle_feedback_candidate_and_tracking |
| `0x0D6588` | idle_feedback_term_limiter_speed_limit_1 | f32 | 300 | same | **it** > [65FC] | `0x052084` idle_feedback_term_limiter |
| `0x0D658C` | idle_feedback_term_limiter_rpm_lag_k03125_capped_margin | f32 | 10 | same | ([6628] + **it**) > [6624] | `0x052084` idle_feedback_term_limiter |
| `0x0D6590` | idle_feedback_term_limiter_idle_feedback_candidate_limit | f32 | 10 | same | **it** > [89F8]<br>max(**it**, 0) or max(**it**, -[8AE4]) > [89E0]<br>[89E4] > [89E0] or max(**it**, 0) or max(**it**, -[8AE4]) | `0x052084` idle_feedback_term_limiter |
| `0x0D6594` | idle_feedback_term_limiter_speed_limit_2 | f32 | 2 | same | **it** > [65FC] | `0x052084` idle_feedback_term_limiter |
| `0x0D6598` | idle_feedback_term_limiter_speed_limit_3 | f32 | 4 | same | **it** > [65FC] | `0x052084` idle_feedback_term_limiter |
| `0x0D659C` | idle_feedback_term_limiter_rpm_change_limit_1 | f32 | -50 | same | -50 or **it** > [6634] | `0x052084` idle_feedback_term_limiter |
| `0x0D65A0` | idle_feedback_term_limiter_rpm_change_limit_2 | f32 | -50 | same | **it** or -50 > [6634] | `0x052084` idle_feedback_term_limiter |
| `0x0D65A4` | idle_air_learn_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x052644` idle_air_learn_permit |
| `0x0D65A8` | idle_air_learn_rpm_limit_low | f32 | -35.2 | same | **it** > ([6624] - [895C]) | `0x052644` idle_air_learn_permit |
| `0x0D65AC` | idle_air_learn_rpm_limit_high | f32 | 35.2 | same | **it** > ([6624] - [895C]) | `0x052644` idle_air_learn_permit |
| `0x0D65B0` | idle_air_learn_load_change_fast_limit_low | f32 | -0.05 | same | **it** > [73D8] | `0x052644` idle_air_learn_permit |
| `0x0D65B4` | idle_air_learn_load_change_fast_limit_high | f32 | 0.05 | same | **it** > [73D8] | `0x052644` idle_air_learn_permit |
| `0x0D65B8` | idle_air_learn_plate_target_pedal_copy_limit | f32 | 0.001 | same | **it** > [8434] | `0x052644` idle_air_learn_permit |
| `0x0D65BC` | idle_air_learn_idle_air_wanted_change_limit | f32 | 0.1 | same | **it** > \|[87A4] - 0\| | `0x052644` idle_air_learn_permit |
| `0x0D65C0` | idle_air_learn_cells_start_coolant_limit | f32 | -40 | same | **it** > [6354] | `0x052BCE` idle_air_learn_cells |
| `0x0D65C4` | idle_air_learn_idle_air_demand_clamped_limit | f32 | 0 | same | [87A0] > **it** | `0x052644` idle_air_learn_permit |
| `0x0D65C8` | idle_air_learn_cells_idle_feedback_air_term_limit_high | f32 | 0.1 | same | **it** > [8998] | `0x052BCE` idle_air_learn_cells |
| `0x0D65CC` | idle_air_learn_cells_idle_feedback_air_term_limit_low | f32 | -0.1 | same | **it** > [8998] | `0x052BCE` idle_air_learn_cells |
| `0x0D65D0` | idle_air_learn_cells_idle_air_learn_cold_margin_1 | f32 | 0.08 | same | ([8A1C] + **it**) or [8A1C] or ([8A1C] - 0.08) or (? + **it**) > -1 or -0.6<br>1 > ([8A1C] + **it**) or [8A1C] or ([8A1C] - 0.08)<br>[8A1C] = -1 or 1 or ([8A1C] + **it**) or ? | `0x052BCE` idle_air_learn_cells |
| `0x0D65D4` | idle_air_learn_cells_idle_air_learn_cold_margin_2 | f32 | 0.08 | same | ([8A1C] + 0.08) or [8A1C] or ([8A1C] - **it**) or (? + 0.08) > -1 or -0.6<br>1 > ([8A1C] + 0.08) or [8A1C] or ([8A1C] - **it**) | `0x052BCE` idle_air_learn_cells |
| `0x0D65D8` | idle_air_learn_cells_limit_1 | f32 | -0.6 | same | ? > -1 or **it** or -0.6 or -1 | `0x052BCE` idle_air_learn_cells |
| `0x0D65DC` | idle_air_learn_cells_limit_2 | f32 | 0.6 | same | 1 or **it** or 6 or 1 > ? | `0x052BCE` idle_air_learn_cells |
| `0x0D65E8` | idle_air_learn_cells_limit_3 | f32 | -0.6 | same | ? > -1 or -0.6 or **it** or -1 | `0x052BCE` idle_air_learn_cells |
| `0x0D65EC` | idle_air_learn_cells_limit_4 | f32 | 6 | same | 1 or 0.6 or **it** or 1 > ? | `0x052BCE` idle_air_learn_cells |
| `0x0D65F8` | idle_air_learn_cells_limit_5 | f32 | -1 | same | ? > -1 or -0.6 or -0.6 or **it** | `0x052BCE` idle_air_learn_cells |
| `0x0D6600` | idle_air_learn_cells_limit_6 | f32 | -1 | same | ? > **it** or -0.6 or -0.6 or -1<br>[8A1C] = **it** or 1 or ([8A1C] + 0.08) or ?<br>[3428] = **it** or 1 or ([8A1C] + 0.08) or ? | `0x052BCE` idle_air_learn_cells |
| `0x0D6604` | idle_air_learn_cells_limit_7 | f32 | 1 | same | 1 or 0.6 or 6 or **it** > ? | `0x052BCE` idle_air_learn_cells |
| `0x0D660C` | idle_air_learn_cells_limit_8 | f32 | 1 | same | **it** or 0.6 or 6 or 1 > ?<br>[8A1C] = -1 or **it** or ([8A1C] + 0.08) or ?<br>[3428] = -1 or **it** or ([8A1C] + 0.08) or ? | `0x052BCE` idle_air_learn_cells |
| `0x0D6620` | steering_air_rpm_limit | f32 | 2000 | same | **it** > [6624] | `0x052F80` steering_air_step |
| `0x0D6624` | steering_air_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x052F80` steering_air_step |
| `0x0D6628` | steering_air_idle_air_steering_on_value_high | f32 | 1.5 | same | [8A40] = **it** or 0 | `0x052F80` steering_air_step |
| `0x0D662C` | steering_air_idle_air_steering_on_value_low | f32 | 0 | same | [8A40] = 1.5 or **it** | `0x052F80` steering_air_step |
| `0x0D6630` | steering_air_speed_limit | f32 | 6 | same | **it** > [65FC] | `0x052F80` steering_air_step |
| `0x0D6634` | steering_air_idle_air_steering_on_step_down | f32 | 0.012 | same | [8A40] = max(([8A40] - **it**), 0) | `0x052F80` steering_air_step |
| `0x0D6638` | idle_load_air_follow_step_down | f32 | 100 | same | [8A50] = max(([8A50] - **it**), [8A4C])<br>returns max(([8A50] - **it**), [8A4C]) | `0x0530E4` idle_load_air_follow |
| `0x0D663C` | idle_air_target_offset_speed_limit_1 | f32 | 300 | same | 300 or **it** > [65FC] | `0x053124` idle_air_target_offset |
| `0x0D6640` | idle_air_target_offset_speed_limit_2 | f32 | 300 | same | **it** or 300 > [65FC] | `0x053124` idle_air_target_offset |
| `0x0D6644` | idle_air_learn_idle_target_second_copy_limit | f32 | 10000 | same | **it** > ([8964] - [8924]) | `0x052644` idle_air_learn_permit |
| `0x0D6648` | steering_air_request_coolant_limit | f32 | 40 | same | **it** > [6350] | `0x053248` steering_air_request |
| `0x0D664C` | steering_air_request_rpm_limit_1 | f32 | 1500 | same | **it** > [6624]<br>(**it** + 50) > [6624] | `0x053248` steering_air_request |
| `0x0D6650` | steering_air_request_rpm_limit_2 | f32 | 0 | same | **it** or 0 > [6624] | `0x053248` steering_air_request |
| `0x0D6654` | steering_air_request_rpm_limit_3 | f32 | 0 | same | 0 or **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6658` | steering_air_request_speed_limit_high | f32 | 300 | same | **it** > [65FC] | `0x053248` steering_air_request |
| `0x0D665C` | steering_air_request_rpm_change_limit_low | f32 | -100 | same | **it** > [6634] | `0x053248` steering_air_request |
| `0x0D6660` | steering_air_request_rpm_limit_4 | f32 | 0 | same | **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6664` | steering_air_request_rpm_limit_5 | f32 | 0 | same | **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6668` | steering_air_request_speed_limit_low | f32 | 100 | same | **it** > [65FC] | `0x053248` steering_air_request |
| `0x0D666C` | steering_air_request_rpm_change_limit_high | f32 | 100 | same | **it** > [6634] | `0x053248` steering_air_request |
| `0x0D6670` | steering_air_request_rpm_limit_6 | f32 | 0 | same | **it** > [6624] | `0x053248` steering_air_request |
| `0x0D6674` | idle_air_steering_rpm_limit | f32 | 500 | same | **it** > [6624] | `0x05336A` idle_air_steering |
| `0x0D6678` | idle_air_steering_idle_air_steering_pump_step_up | f32 | 1 | same | [8A60] = ([8A70] + **it**) or [8A70] or 0 | `0x05336A` idle_air_steering |
| `0x0D667C` | idle_air_steering_pump_idle_air_value_1 | f32 | 0.8 | same | [8A70] = 0.8 or **it** | `0x05336A` idle_air_steering |
| `0x0D6680` | idle_air_steering_pump_idle_air_value_2 | f32 | 0.8 | same | [8A70] = **it** or 0.8 | `0x05336A` idle_air_steering |
| `0x0D6684` | idle_air_steering_outside_pressure_limit | f32 | 400 | same | **it** > [6898] | `0x05336A` idle_air_steering |
| `0x0D6688` | wheel_far_idle_air_zero_idle_air_wheel_far_value | f32 | 0 | same | [8A64] = **it** | `0x0533DE` wheel_far_idle_air_zero |
| `0x0D668C` | wheel_far_idle_air_zero_idle_air_wheel_far_step_down | f32 | 0 | same | [8A64] = max(([8A64] - **it**), 0) | `0x0533DE` wheel_far_idle_air_zero |
| `0x0D6690` | steering_edge_air_zero_speed_limit | f32 | 0 | same | [65FC] > **it** | `0x053498` steering_edge_air_zero |
| `0x0D6694` | steering_edge_air_zero_coolant_limit_high | f32 | 119 | same | **it** > [6350] | `0x053498` steering_edge_air_zero |
| `0x0D6698` | steering_edge_air_zero_coolant_limit_low | f32 | 118 | same | **it** > [6350] | `0x053498` steering_edge_air_zero |
| `0x0D669C` | steering_edge_air_zero_idle_speed_target_final_limit | f32 | 10000 | same | \|[895C] - [6624]\| > **it** | `0x053498` steering_edge_air_zero |
| `0x0D66A0` | steering_edge_air_zero_idle_air_steering_edge_value | f32 | 0 | same | [8A6C] = **it** or 0 | `0x053498` steering_edge_air_zero |
| `0x0D66A4` | at_gear_air_at_rpm_slip_cell_limit_high | f32 | 12800 | same | **it** > ([8A84] - [8A88]) | `0x05363A` at_gear_air_permit |
| `0x0D66A8` | at_gear_air_at_rpm_slip_cell_limit_low | f32 | 12700 | same | **it** > ([8A84] - [8A88]) | `0x05363A` at_gear_air_permit |
| `0x0D66AC` | at_gear_air_gearbox_value_zero_limit | f32 | 500 | same | **it** > [5E5C] | `0x05363A` at_gear_air_permit |
| `0x0D66B0` | idle_air_in_gear_at_speed_limit | f32 | 300 | same | **it** > [65FC] | `0x0536BC` idle_air_in_gear_at |
| `0x0D66B4` | idle_air_in_gear_at_rpm_slip_cell_margin | f32 | 0 | same | [8A84] > ([8AB0] - **it**) | `0x0536BC` idle_air_in_gear_at |
| `0x0D66B8` | idle_air_in_gear_at_slip_high_2_margin | f32 | 0 | same | ([8AB4] - **it**) > [8A84] | `0x0536BC` idle_air_in_gear_at |
| `0x0D66BC` | at_gear_step_air_ceiling | f32 | 0 | same | [8A98] = min(([8A98] + 0), **it**)<br>returns min(([8A98] + 0), **it**) or ? | `0x05390A` at_gear_step_air_calc |
| `0x0D66C0` | at_gear_step_air_step_up | f32 | 0 | same | [8A98] = min(([8A98] + **it**), 0)<br>returns min(([8A98] + **it**), 0) or ? | `0x05390A` at_gear_step_air_calc |
| `0x0D66C4` | at_gear_step_air_step_down | f32 | 0 | same | [8A98] = max(([8A98] - **it**), 0) | `0x05390A` at_gear_step_air_calc |
| `0x0D66C8` | idle_air_electric_load_rpm_limit | f32 | 10000 | same | **it** > [6624]<br>(**it** + 50) > [6624] | `0x0539C8` idle_air_electric_load |
| `0x0D66CC` | idle_air_electric_load_idle_air_electrical_value | f32 | 0.6 | same | [8AC4] = (min(((([8AC8] + [8ACC]) + [8AD0]) + [8AC0]), **it**) + [8ADC])<br>returns (min(((([8AC8] + [8ACC]) + [8AD0]) + [8AC0]), **it**) + [8ADC]) or ? | `0x0539C8` idle_air_electric_load |
| `0x0D66D0` | idle_air_electric_load_lights_idle_air_value | f32 | 0.17 | same | [8AC8] = **it** or 0 | `0x0539C8` idle_air_electric_load |
| `0x0D66D4` | idle_air_electric_load_blower_idle_air_value | f32 | 0.18 | same | [8ACC] = **it** or 0 | `0x0539C8` idle_air_electric_load |
| `0x0D66D8` | idle_air_electric_load_defogger_idle_air_value | f32 | 0.25 | same | [8AD0] = **it** or 0 | `0x0539C8` idle_air_electric_load |
| `0x0D66DC` | idle_air_for_air_pump_air_pump_start_idle_air_step_down | f32 | 100 | same | [8AD8] = max(([8AD8] - **it**), 0) | `0x053A76` idle_air_for_air_pump |
| `0x0D66E0` | idle_air_fans_speed_limit_1 | f32 | 4 | same | **it** or 4 > [65FC] | `0x053AF8` idle_air_fans |
| `0x0D66E4` | idle_air_fans_speed_limit_2 | f32 | 4 | same | 4 or **it** > [65FC] | `0x053AF8` idle_air_fans |
| `0x0D66E8` | idle_air_fans_idle_air_fan_part_value_low | f32 | 0.06 | same | [8AC0] = **it** | `0x053AF8` idle_air_fans |
| `0x0D66EC` | idle_air_fans_idle_air_fan_part_value_high | f32 | 0.3 | same | [8AC0] = **it** | `0x053AF8` idle_air_fans |
| `0x0D66F0` | idle_air_timing_term_idle_air_for_retarded_timing_smoothing_1 | f32 | 0.5 | same | [8AFC] = smooth([8B00], [8AFC], **it**)<br>returns table 0AF058 or smooth([8B00], [8AFC], **it**) or ? | `0x053ED8` idle_air_timing_term |
| `0x0D66F4` | idle_air_timing_term_idle_air_for_retarded_timing_smoothing_2 | f32 | 0.0625 | same | [8AFC] = smooth([8B00], [8AFC], **it**) | `0x053ED8` idle_air_timing_term |
| `0x0D66F8` | idle_air_timing_term_cold_retard_air_state_factor_value_1 | f32 | 1 | same | [8B0C] = **it** or 1 or 1 or 1 or 1 or ? | `0x053ED8` idle_air_timing_term |
| `0x0D66FC` | idle_air_timing_term_cold_retard_air_state_factor_value_2 | f32 | 1 | same | [8B0C] = 1 or 1 or **it** or 1 or 1 or ? | `0x053ED8` idle_air_timing_term |
| `0x0D6700` | idle_air_timing_term_cold_retard_air_state_factor_value_3 | f32 | 1 | same | [8B0C] = 1 or 1 or 1 or **it** or 1 or ? | `0x053ED8` idle_air_timing_term |
| `0x0D6704` | idle_air_timing_term_cold_retard_air_state_factor_value_4 | f32 | 1 | same | [8B0C] = 1 or 1 or 1 or 1 or **it** or ? | `0x053ED8` idle_air_timing_term |
| `0x0D670C` | idle_air_speed_sag_term_idle_air_pull_away_step_down_1 | f32 | 0.005 | same | [8B5C] = max(([8B5C] - **it**), [8BB4]) | `0x054852` idle_air_speed_sag_term |
| `0x0D6710` | idle_air_speed_sag_term_idle_air_pull_away_step_down_2 | f32 | 0.01 | same | [8B5C] = max(([8B5C] - **it**), 0) | `0x054852` idle_air_speed_sag_term |
| `0x0D6714` | idle_air_speed_sag_term_idle_air_pull_away_step_down_3 | f32 | 1 | same | [8B5C] = max(([8B5C] - **it**), 0) | `0x054852` idle_air_speed_sag_term |
| `0x0D6718` | idle_air_speed_sag_term_pullaway_rpm_line_factor | f32 | 0.7 | same | [8B50] = max((([8BA4] - [8BB0]) + [8BA8] * **it**), [8B54]) or ? | `0x054852` idle_air_speed_sag_term |
| `0x0D671C` | idle_air_speed_sag_term_rpm_one_turn_last_pass_number | f32 | 2 | same | (([8BA4] - [8BB0]) + [8BA8] * (0.7 or **it**)) | `0x054852` idle_air_speed_sag_term |
| `0x0D6720` | idle_air_speed_sag_term_limit_low | f32 | 4 | same | [65FC] > **it** | `0x054852` idle_air_speed_sag_term |
| `0x0D6724` | idle_air_speed_sag_term_limit_high | f32 | 5 | same | [65FC] > **it** | `0x054852` idle_air_speed_sag_term |
| `0x0D6728` | anti_stall_coolant_limit_high | f32 | 60 | same | **it** > [6350] | `0x054B18` anti_stall_permit |
| `0x0D672C` | anti_stall_coolant_limit_low | f32 | 55 | same | **it** > [6350] | `0x054B18` anti_stall_permit |
| `0x0D6730` | anti_stall_air_anti_stall_air_raw_step_down | f32 | 1 | same | [8BBC] = max(([8B60] - **it**), 0) or ?<br>returns max(([8B60] - **it**), 0) or ? | `0x054CA2` anti_stall_air_calc |
| `0x0D6734` | anti_stall_air_idle_air_anti_stall_number | f32 | 0.4 | same | ([8B60] - (1 or **it**))<br>max(([8B60] - 1) or ([8B60] - (1 or **it**)), 0) | `0x054CA2` anti_stall_air_calc |
| `0x0D6738` | anti_stall_air_rpm_margin_low | f32 | -100 | same | [6624] > ([8B8C] + **it**) | `0x054CA2` anti_stall_air_calc |
| `0x0D673C` | anti_stall_air_rpm_margin_high | f32 | 100 | same | [6624] > ([8B8C] + **it**) | `0x054CA2` anti_stall_air_calc |
| `0x0D6740` | anti_stall_air_anti_stall_air_slow_smoothing | f32 | 0.003 | same | [8B6C] = smooth([8B68], [8B6C], **it**) | `0x054CA2` anti_stall_air_calc |
| `0x0D6744` | idle_sag_rpm_lag_smoothing | f32 | 0.25 | same | [8B7C] = smooth([6624], [8B7C], **it**) | `0x054BB8` idle_sag_rpm_lag_step |
| `0x0D6748` | anti_stall_rpm_change_anti_stall_rpm_lag_smoothing | f32 | 0.5 | same | [8B80] = smooth([6624], [8B80], **it**)<br>returns smooth([6624], [8B80], **it**) | `0x0549FA` anti_stall_rpm_change_calc |
| `0x0D674C` | idle_target_ramp_idle_target_ramped_step_up | f32 | 1 | same | [8B8C] = min(([8B8C] + **it**), [895C])<br>returns min([8B8C], [8BC8]) or min(([8B8C] + **it**), [895C]) or ? | `0x054BF2` idle_target_ramp_step |
| `0x0D6750` | anti_stall_air_store_idle_battery_max_of_2_limit | f32 | 100 | same | **it** > ([8B9C] - [8B90]) | `0x054F36` anti_stall_air_store |
| `0x0D6754` | anti_stall_air_store_anti_stall_air_raw_limit | f32 | 2 | same | [8BBC] > **it** | `0x054F36` anti_stall_air_store |
| `0x0D6758` | anti_stall_air_store_idle_air_anti_stall_factor | f32 | 0 | same | [8B60] = ([8BBC] * **it**) or [8BBC] | `0x054F36` anti_stall_air_store |
| `0x0D675C` | idle_battery_lag_smoothing | f32 | 0.5 | same | [8B90] = smooth([4130], [8B90], **it**)<br>returns smooth([4130], [8B90], **it**) | `0x054F18` idle_battery_lag_step |
| `0x0D6760` | idle_feedback_carry_over_floor | f32 | -1 | same | [8BF4] = limit(([8BF4] + [8C0C]), **it** to 5)<br>returns limit(([8BF4] + [8C0C]), **it** to 5) or ? | `0x0553C4` idle_feedback_carry_over_calc |
| `0x0D6764` | idle_feedback_carry_over_ceiling | f32 | 5 | same | [8BF4] = limit(([8BF4] + [8C0C]), -1 to **it**)<br>returns limit(([8BF4] + [8C0C]), -1 to **it**) or ? | `0x0553C4` idle_feedback_carry_over_calc |
| `0x0D6768` | idle_air_subtracted_step_up | f32 | 0.036 | same | [8C20] = min(([8C20] + **it**), [8C24])<br>returns min(([8C20] + **it**), [8C24]) or ? | `0x0556A0` idle_air_subtracted_ramp |
| `0x0D676C` | idle_air_subtracted_step_down | f32 | 0.008 | same | [8C20] = max(([8C20] - **it**), 0) | `0x0556A0` idle_air_subtracted_ramp |
| `0x0D6770` | idle_air_subtract_conditions_speed_limit_1 | f32 | 4 | same | **it** > [65FC] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6774` | idle_air_subtract_conditions_speed_limit_2 | f32 | 2 | same | **it** > [65FC] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6778` | idle_air_subtract_conditions_speed_limit_3 | f32 | 15 | same | **it** > [65FC] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D677C` | idle_air_subtract_conditions_coolant_limit_low | f32 | 55 | same | **it** > [6350] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6780` | idle_air_subtract_conditions_coolant_limit_high | f32 | 60 | same | **it** > [6350] | `0x0555A0` idle_air_subtract_conditions |
| `0x0D6788` | idle_air_subtract_parts_at_air_takeoff_integral_step_up | f32 | 0.002 | same | [8C30] = ([8C30] + **it**) | `0x0558AC` idle_air_subtract_parts |
| `0x0D678C` | idle_air_subtract_parts_at_air_takeoff_integral_step_down | f32 | 0.002 | same | [8C30] = ([8C30] - **it**) | `0x0558AC` idle_air_subtract_parts |
| `0x0D6790` | idle_air_subtract_parts_idle_air_subtracted_limit | f32 | 1 | same | **it** > \|[8C20] - [8C24]\| | `0x0558AC` idle_air_subtract_parts |
| `0x0D6794` | throttle_rundown_target_throttle_pos_main_unit_margin | f32 | 4.4 | same | hysteresis([6228], (**it** + [20F4]), 0.122) = 1<br>[8C94] = ? | `0x055D10` throttle_rundown_target |
| `0x0D6798` | throttle_rundown_target_throttle_pos_main_unit_limit | f32 | 0.122 | same | hysteresis([6228], (4.4 + [20F4]), **it**) = 1<br>[8C94] = ? | `0x055D10` throttle_rundown_target |
| `0x0D679C` | throttle_rundown_target_coolant_limit | f32 | 20 | same | **it** > [6350] | `0x055D10` throttle_rundown_target |
| `0x0D67A0` | throttle_rundown_target_throttle_rundown_opening_value | f32 | 2 | same | [8C88] = **it** | `0x055D10` throttle_rundown_target |
| `0x0D67A4` | throttle_rundown_target_throttle_rundown_opening_step_down_1 | f32 | 0 | same | [8C88] = max(([8C88] - **it**), table 0AEEE4)<br>returns max(table 0AEEE4, 2) or max(([8C88] - **it**), table 0AEEE4) or ? | `0x055D10` throttle_rundown_target |
| `0x0D67A8` | throttle_rundown_target_throttle_rundown_opening_step_down_2 | f32 | 0.47 | same | [8C88] = max(([8C88] - **it**), table 0AEEE4) | `0x055D10` throttle_rundown_target |
| `0x0D67AC` | throttle_rundown_target_throttle_rundown_opening_floor | f32 | 2 | same | [8C88] = max(table 0AEEE4, **it**)<br>returns max(table 0AEEE4, **it**) or max(([8C88] - 0), table 0AEEE4) or ? | `0x055D10` throttle_rundown_target |
| `0x0D67B0` | throttle_rundown_slow_enough_rpm_limit | f32 | 550 | same | [6624] > **it** | `0x055E5E` throttle_rundown_slow_enough |
| `0x0D67B4` | idle_air_rpm_falls_term_idle_speed_target_final_margin | f32 | 600 | same | ([895C] + **it**) > [6624] | `0x05408C` idle_air_rpm_falls_term |
| `0x0D67B8` | idle_air_rpm_falls_term_coolant_limit | f32 | 40 | same | **it** > [6350] | `0x05408C` idle_air_rpm_falls_term |
| `0x0D67BC` | idle_air_rpm_falls_term_pedal_limit | f32 | 4.8 | same | **it** > [64D8] | `0x05408C` idle_air_rpm_falls_term |
| `0x0D67C0` | idle_air_rpm_falls_term_speed_limit | f32 | 10 | same | **it** > [65FC] | `0x05408C` idle_air_rpm_falls_term |
| `0x0D67C4` | idle_air_rpm_falls_term_step_down | f32 | 0 | same | [8B14] = table 0AEF04 or max(([8B14] - **it**), 0)<br>returns table 0AEF04 or max(([8B14] - **it**), 0) | `0x05408C` idle_air_rpm_falls_term |
| `0x0D86FC` | rear_o2_heater_duty_seconds_since_start_1024ms_margin_1 | u16 | 15 | same | [67EA] >= (**it** + [8D9C]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D86FE` | rear_o2_heater_duty_seconds_since_start_1024ms_margin_2 | u16 | 61 | same | [67EA] >= (**it** + [8D9C]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8700` | rear_o2_heater_duty_seconds_since_start_1024ms_margin_3 | u16 | 63999 | same | [67EA] >= (**it** + [8D9C]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8704` | rear_o2_heater_duty_battery_limit_low | f32 | 11 | same | **it** > [4130] | `0x057FCC` rear_o2_heater_duty |
| `0x0D8708` | rear_o2_heater_duty_battery_limit_high | f32 | 15.9 | same | **it** > [4130] | `0x057FCC` rear_o2_heater_duty |
| `0x0D870C` | rear_o2_heater_duty_rpm_limit | f32 | 8000 | same | **it** > [6624] | `0x057FCC` rear_o2_heater_duty |
| `0x0D8710` | rear_o2_heater_duty_coolant_limit | f32 | -15 | same | **it** > [6350] | `0x057FCC` rear_o2_heater_duty |
| `0x0D8714` | rear_o2_heater_duty_load_margin | f32 | 0.03 | same | [63F8] > ([8D84] + **it**) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8718` | rear_o2_heater_duty_start_coolant_limit | f32 | 0 | same | [6354] > **it** | `0x057FCC` rear_o2_heater_duty |
| `0x0D871C` | rear_o2_heater_duty_coolant_at_engine_stop_2_limit_1 | f32 | 5 | same | **it** or 5 > ([218C] - [6354]) | `0x057FCC` rear_o2_heater_duty |
| `0x0D8720` | rear_o2_heater_duty_coolant_at_engine_stop_2_limit_2 | f32 | 5 | same | 5 or **it** > ([218C] - [6354]) | `0x057FCC` rear_o2_heater_duty |

## Cells in the list

| Cell | Project name |
|---|---|
| `[20F4]` | throttle_sensor_offset_kept |
| `[2150]` | throttle_spring_rest |
| `[218C]` | coolant_at_engine_stop_2 |
| `[3428]` | idle_air_cell_base |
| `[345C]` | learned_idle_air_record |
| `[3464]` | idle_air_average |
| `[346C]` | idle_air_average_count |
| `[4130]` | battery_voltage |
| `[42FC]` | manifold_pressure_4ms |
| `[5E5C]` | gearbox_value_5E5C_zero |
| `[5E70]` | gearbox_value_5E70_zero |
| `[61FC]` | manifold_pressure_mean |
| `[6228]` | throttle_pos_main_unit |
| `[624A]` | throttle_pos_feedback_count |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_at_start |
| `[63B0]` | battery_voltage_lag |
| `[63C4]` | mass_airflow_gps |
| `[63F8]` | engine_load |
| `[64D8]` | accel_pedal |
| `[6598]` | throttle_motor_supply_volts |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6628]` | rpm_lag_k03125_capped |
| `[6634]` | rpm_change |
| `[67EA]` | seconds_since_start_1024ms |
| `[67EC]` | passes_since_cranking |
| `[6898]` | atm_pressure_current |
| `[73D8]` | load_change_fast |
| `[842C]` | final_plate_target |
| `[8434]` | plate_target_pedal_copy |
| `[8798]` | idle_air_plate |
| `[87A0]` | idle_air_demand_clamped |
| `[87A4]` | idle_air_wanted_change |
| `[87F0]` | base_idle_air_even_step |
| `[87F4]` | base_idle_air_step |
| `[87FC]` | idle_air_manual_state_1_valves_closed_copy |
| `[8824]` | idle_air_auto_state_1_valves_closed_copy |
| `[88F4]` | min_idle_air_slewed |
| `[88F8]` | min_idle_air_target |
| `[8900]` | min_idle_air_learned_share |
| `[890C]` | idle_target_plus_margin |
| `[8912]` | idle_work_countdown |
| `[891A]` | passes_since_overrun_cut |
| `[8920]` | idle_target_base |
| `[8924]` | idle_target_after_ramp |
| `[8930]` | idle_floor_electrical |
| `[8934]` | idle_target_aircon_offset |
| `[8938]` | idle_floor_steering |
| `[893C]` | idle_floor_max |
| `[8940]` | idle_floor_battery_or_ac |
| `[8944]` | idle_target_low_battery |
| `[8948]` | idle_target_offset |
| `[894C]` | idle_low_battery_line |
| `[8954]` | idle_floor_in_gear |
| `[8958]` | idle_target_ceiling |
| `[895C]` | idle_speed_target_final |
| `[8960]` | idle_adjust_rpm |
| `[8964]` | idle_target_second_copy |
| `[897C]` | passes_since_steering_air |
| `[897E]` | calls_since_8991_step |
| `[8980]` | ac_pressure_switch_passes |
| `[8982]` | battery_under_12v_passes |
| `[8984]` | battery_under_11v5_passes |
| `[8986]` | passes_since_low_battery |
| `[8988]` | passes_since_start_speed |
| `[898A]` | battery_weak_with_ac_passes |
| `[898C]` | cam_off_rest_passes |
| `[898E]` | radiator_fan_passes |
| `[8998]` | idle_feedback_air_term |
| `[899C]` | idle_feedback_tracking_state |
| `[89A0]` | idle_map_steady |
| `[89A4]` | idle_manifold_pressure |
| `[89A8]` | idle_pressure_filter_weight |
| `[89AC]` | idle_feedback_rpm |
| `[89B0]` | idle_speed_aim |
| `[89B4]` | idle_wanted_rpm_error_share |
| `[89B8]` | idle_wanted_map |
| `[89C0]` | idle_air_per_turn |
| `[89C4]` | idle_map_correction |
| `[89CC]` | idle_air_fill_term |
| `[89D0]` | idle_air_engine_term |
| `[89D4]` | idle_pressure_weight |
| `[89DC]` | idle_feedback_minus_slow_part |
| `[89E0]` | idle_feedback_lower_limit |
| `[89E4]` | idle_feedback_room_up |
| `[89F0]` | idle_rpm_error_wanted |
| `[89F8]` | idle_feedback_candidate |
| `[89FC]` | idle_pressure_last_work_pass |
| `[8A00]` | idle_feedback_pass_counters |
| `[8A02]` | steering_switch_on_passes |
| `[8A04]` | passes_since_steering_pump |
| `[8A06]` | ac_off_passes |
| `[8A08]` | in_gear_passes |
| `[8A0A]` | passes_in_neutral_idle |
| `[8A0C]` | passes_since_overrun_cut_8A0C |
| `[8A1C]` | idle_air_learn_cold |
| `[8A26]` | idle_learn_condition_passes |
| `[8A28]` | idle_learn_up_passes |
| `[8A2A]` | idle_learn_down_passes |
| `[8A2C]` | idle_load_switches_still_passes |
| `[8A2E]` | passes_since_wheel_turned |
| `[8A30]` | neutral_switch_still_passes |
| `[8A32]` | idle_learn_condition_2_passes |
| `[8A40]` | idle_air_steering_on |
| `[8A44]` | steering_pump_on_passes |
| `[8A46]` | passes_since_steering_on |
| `[8A4C]` | idle_load_air_wanted |
| `[8A50]` | idle_load_air |
| `[8A60]` | idle_air_steering_pump |
| `[8A64]` | idle_air_wheel_far |
| `[8A6C]` | idle_air_steering_edge |
| `[8A70]` | steering_pump_idle_air |
| `[8A76]` | steering_rpm_drop_passes |
| `[8A78]` | passes_since_wheel_far |
| `[8A7A]` | passes_under_500_rpm |
| `[8A7C]` | steering_on_passes_left |
| `[8A84]` | at_rpm_slip_cell |
| `[8A88]` | at_lowest_slip_in_gear |
| `[8A98]` | at_gear_step_air |
| `[8A9E]` | passes_since_neutral_left |
| `[8AB0]` | at_slip_high_1 |
| `[8AB4]` | at_slip_high_2 |
| `[8AC0]` | idle_air_fan_part |
| `[8AC4]` | idle_air_electrical |
| `[8AC8]` | lights_idle_air |
| `[8ACC]` | blower_idle_air |
| `[8AD0]` | defogger_idle_air |
| `[8AD8]` | air_pump_start_idle_air |
| `[8ADC]` | idle_air_sai_pump |
| `[8AE4]` | idle_air_after_start |
| `[8AF4]` | after_start_fade_passes_warm |
| `[8AF6]` | after_start_fade_passes |
| `[8AFC]` | idle_air_for_retarded_timing |
| `[8B00]` | cold_retard_air_wanted |
| `[8B0C]` | cold_retard_air_state_factor |
| `[8B14]` | idle_air_rpm_falls |
| `[8B20]` | drift_air_meter_steady |
| `[8B24]` | drift_air_asked_steady |
| `[8B2C]` | drift_slow_part |
| `[8B30]` | idle_air_drift_added |
| `[8B34]` | drift_quick_part |
| `[8B38]` | drift_error |
| `[8B3C]` | drift_slow_part_low_limit |
| `[8B40]` | idle_drift_fast_low |
| `[8B4A]` | drift_switches_still_passes |
| `[8B4C]` | drift_steady_idle_passes |
| `[8B50]` | pullaway_rpm_line |
| `[8B54]` | pullaway_line_lowest |
| `[8B5C]` | idle_air_pull_away |
| `[8B60]` | idle_air_anti_stall |
| `[8B68]` | anti_stall_air_table |
| `[8B6C]` | anti_stall_air_slow |
| `[8B7C]` | idle_sag_rpm_lag |
| `[8B80]` | anti_stall_rpm_lag |
| `[8B8C]` | idle_target_ramped |
| `[8B90]` | idle_battery_lag |
| `[8B9C]` | idle_battery_max_of_2 |
| `[8BA0]` | anti_stall_key_on_mark |
| `[8BA4]` | rpm_one_turn_last_pass |
| `[8BA8]` | rpm_slow_last_pass |
| `[8BB0]` | pullaway_line_margin |
| `[8BB4]` | pullaway_air_raw |
| `[8BBC]` | anti_stall_air_raw |
| `[8BC8]` | idle_target_last_pass_stall |
| `[8BCC]` | pullaway_steps |
| `[8BCE]` | accel_released_count |
| `[8BDC]` | idle_speed_history |
| `[8BE4]` | idle_air_average_gear_part |
| `[8BEE]` | idle_air_average_passes |
| `[8BF4]` | idle_feedback_carry_over |
| `[8C0C]` | idle_feedback_value_last_pass |
| `[8C14]` | idle_air_plate_floor |
| `[8C1C]` | outside_torque_floor_plate |
| `[8C20]` | idle_air_subtracted |
| `[8C24]` | idle_air_less_sum |
| `[8C30]` | at_air_takeoff_integral |
| `[8C64]` | torque_cap_feedback_i |
| `[8C6C]` | outside_cap_minus_torque |
| `[8C70]` | torque_cap_fall_per_pass |
| `[8C7C]` | throttle_press_shut_position |
| `[8C80]` | press_shut_far_passes |
| `[8C82]` | press_shut_near_passes |
| `[8C88]` | throttle_rundown_opening |
| `[8C90]` | run_down_step_passes_1 |
| `[8C92]` | run_down_step_passes_2 |
| `[8C94]` | rundown_plate_open |
| `[8C98]` | passes_with_65A9_on |
| `[8C9A]` | passes_with_65A9_off |
| `[8C9C]` | ecu_test_step |
| `[8C9E]` | run_down_motor_full_passes |
| `[8CAF]` | rundown_motor_pushing |
| `[8CB0]` | plate_position_now_stop_check |
| `[8CC8]` | stop_found_passes |
| `[8CD2]` | spring_test_still_at_40_passes |
| `[8CD4]` | spring_test_good_passes |
| `[8CF0]` | pedal_fault_plate |
| `[8CF4]` | passes_since_pedal_fault |
| `[8CF8]` | throttle_spring_test_plate_target |
| `[8D18]` | throttle_position_filter_state |
| `[8D1A]` | throttle_position_filter_old |
| `[8D1E]` | throttle_gain_p_by_error |
| `[8D22]` | servo_p_gain_hold |
| `[8D24]` | throttle_gain_i_held |
| `[8D26]` | throttle_gain_p |
| `[8D32]` | throttle_motor_i_plus_kick |
| `[8D36]` | throttle_motor_friction_offset |
| `[8D3A]` | servo_output |
| `[8D3C]` | throttle_target_ticks |
| `[8D3E]` | throttle_time_since_kick |
| `[8D40]` | throttle_command_limited |
| `[8D44]` | throttle_gain_i_in_use |
| `[8D48]` | throttle_integrator |
| `[8D4C]` | servo_duty_percent |
| `[8D5C]` | throttle_target_step_size |
| `[8D60]` | throttle_spring_rest_count |
| `[8D62]` | throttle_passes_on_target |
| `[8D84]` | rear_heater_load_limit |
| `[8D9C]` | rear_heater_wait_seconds |
