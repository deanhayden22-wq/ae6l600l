# Numbers no definition names: Sensors and network

809 single numbers read by the code at `0x011000`..`0x02DFFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow; "or ?" at the end: on another path something else is stored there.
* "[cell] = **it**" can be a store or the question "is it equal?"; both are written alike.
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

| Address | Name | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|---|
| `0x0C00E5` | throttle_position_counts_limit | u8 | 0 | same | **it** = 1 | `0x01D742` throttle_position_counts |
| `0x0C0208` | ac_output_ac_wanted_passes_limit | u8 | 6 | same | [5BFC] >= **it** | `0x011F16` ac_output |
| `0x0C0209` | ac_compressor_permission_passes_since_ac_pedal_cut_margin | u8 | 16 | same | [5BDA] >= ([5BD8] + **it**) | `0x01200A` ac_compressor_permission |
| `0x0C020A` | ac_compressor_permission_ac_may_be_wanted_passes_limit | u8 | 62 | same | [5BDE] >= **it** | `0x01200A` ac_compressor_permission |
| `0x0C020B` | ac_compressor_permission_ac_start_allowed_passes_limit | u8 | 32 | same | [5BFB] >= **it** | `0x01200A` ac_compressor_permission |
| `0x0C020C` | ac_off_time_ac_on_passes_limit | u8 | 32 | same | [5BFA] >= **it** | `0x01229E` ac_off_time |
| `0x0C020D` | ac_brake_press_timers_ac_brake_presses_limit | u8 | 2 | same | [5BDF] >= **it**<br>[5BFF] >= **it** | `0x012472` ac_brake_press_timers |
| `0x0C020E` | ac_brake_press_timers_ac_brake_presses_b_limit | u8 | 2 | same | [5BE0] >= **it**<br>[5C00] >= **it** | `0x012472` ac_brake_press_timers |
| `0x0C0210` | ac_factory_run_ac_factory_run_passes_limit | u16 | 938 | same | [20AC] > **it** | `0x0126D8` ac_factory_run_permit |
| `0x0C0212` | ac_compressor_permission_run_passes_limit | u16 | 306 | same | [67EC] >= **it** | `0x01200A` ac_compressor_permission |
| `0x0C0214` | ac_off_time_ac_off_time_wanted_value_1 | u16 | 266 | same | [5BD8] = **it** or 266 or 0<br>returns **it** or 266 or 0 | `0x01229E` ac_off_time |
| `0x0C0216` | ac_off_time_ac_off_time_wanted_value_2 | u16 | 266 | same | [5BD8] = 266 or **it** or 0<br>returns 266 or **it** or 0 | `0x01229E` ac_off_time |
| `0x0C0218` | ac_off_time_ac_off_time_wanted_value_3 | u16 | 0 | same | [5BD8] = 266 or 266 or **it**<br>returns 266 or 266 or **it** | `0x01229E` ac_off_time |
| `0x0C021A` | ac_off_time_ac_too_hot_passes_limit | u16 | 234 | same | [5BF4] >= **it** | `0x01229E` ac_off_time |
| `0x0C021C` | ac_off_time_run_passes_limit | u16 | 0 | same | [67EC] >= **it** | `0x01229E` ac_off_time |
| `0x0C021E` | ac_brake_press_timers_passes_since_brake_press_a_limit | u16 | 34 | same | [5BF6] > **it** | `0x012472` ac_brake_press_timers |
| `0x0C0220` | ac_brake_press_timers_passes_since_brake_press_b_limit | u16 | 156 | same | [5BF8] > **it** | `0x012472` ac_brake_press_timers |
| `0x0C0222` | ac_brake_press_counts_run_passes_limit_low | u16 | 37500 | same | [67EC] > **it** | `0x0124F0` ac_brake_press_counts |
| `0x0C0224` | ac_brake_press_counts_run_passes_limit_high | u16 | 65535 | same | [67EC] > **it** | `0x0124F0` ac_brake_press_counts |
| `0x0C0226` | ac_state_settled_ac_passes_since_switch_limit_1 | u16 | 0 | same | [5BDC] >= **it** | `0x012890` ac_state_settled |
| `0x0C0228` | ac_state_settled_ac_passes_since_switch_limit_2 | u16 | 0 | same | [5BDC] >= **it** | `0x012890` ac_state_settled |
| `0x0C022C` | ac_factory_run_rpm_limit_1 | f32 | 2000 | same | **it** > [6624] | `0x0126D8` ac_factory_run_permit |
| `0x0C0230` | ac_factory_run_rpm_limit_2 | f32 | 2000 | same | **it** > [6624] | `0x0126D8` ac_factory_run_permit |
| `0x0C0234` | ac_output_rpm_limit | f32 | 725 | same | **it** > [6624] | `0x011F16` ac_output |
| `0x0C0238` | ac_compressor_permission_rpm_limit | f32 | 3000 | same | **it** > [6624] | `0x01200A` ac_compressor_permission |
| `0x0C023C` | ac_compressor_permission_rpm_change_limit | f32 | -28 | same | [6634] > **it** | `0x01200A` ac_compressor_permission |
| `0x0C0240` | ac_pedal_cut_edge_ac_pedal_edge_limit_margin | f32 | 5 | same | max(([5BEC] - **it**), 0) > [64D8]<br>returns max(([5BEC] - **it**), 0) | `0x012198` ac_pedal_cut_edge |
| `0x0C0244` | ac_pedal_cut_edge_speed_limit | f32 | 4 | same | **it** > [65FC] | `0x012198` ac_pedal_cut_edge |
| `0x0C0248` | ac_coolant_block_limit_high | f32 | 112 | same | **it** > [6350] | `0x012232` ac_coolant_block |
| `0x0C024C` | ac_coolant_block_limit_low | f32 | 111 | same | **it** > [6350] | `0x012232` ac_coolant_block |
| `0x0C0250` | ac_rpm_block_limit_high | f32 | 5800 | same | **it** > [6624] | `0x01227A` ac_rpm_block |
| `0x0C0254` | ac_rpm_block_limit_low | f32 | 5500 | same | **it** > [6624] | `0x01227A` ac_rpm_block |
| `0x0C0258` | ac_off_time_pedal_limit_low | f32 | 65 | same | **it** > [64D8] | `0x01229E` ac_off_time |
| `0x0C025C` | ac_off_time_pedal_limit_high | f32 | 75 | same | **it** > [64D8] | `0x01229E` ac_off_time |
| `0x0C0260` | ac_switch_on_time_rpm_limit | f32 | 500 | same | **it** > [6624] | `0x012432` ac_near_stall_wait |
| `0x0C0264` | ac_brake_press_counts_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x0124F0` ac_brake_press_counts |
| `0x0C0268` | ac_brake_press_counts_coolant_limit_1 | f32 | 60 | same | **it** > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C026C` | ac_brake_press_counts_outside_pressure_limit_high | f32 | 700 | same | **it** > [6898] | `0x0124F0` ac_brake_press_counts |
| `0x0C0270` | ac_brake_press_counts_outside_pressure_limit_low | f32 | 600 | same | **it** > [6898] | `0x0124F0` ac_brake_press_counts |
| `0x0C0274` | ac_brake_press_counts_coolant_limit_2 | f32 | 0 | same | **it** or 30 or 60 > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C0278` | ac_brake_press_counts_coolant_limit_3 | f32 | 30 | same | 0 or **it** or 60 > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C027C` | ac_brake_press_counts_coolant_limit_4 | f32 | 60 | same | 0 or 30 or **it** > [6350] | `0x0124F0` ac_brake_press_counts |
| `0x0C0280` | ac_low_vacuum_flag_speed_limit_high | f32 | 30 | same | **it** > [65FC] | `0x0126A4` ac_low_vacuum_flag |
| `0x0C0284` | ac_low_vacuum_flag_speed_limit_low | f32 | 10 | same | **it** > [65FC] | `0x0126A4` ac_low_vacuum_flag |
| `0x0C0288` | ac_low_vacuum_flag_manifold_pressure_minus_limit | f32 | -350 | same | [6210] > **it** | `0x0126A4` ac_low_vacuum_flag |
| `0x0C028C` | ac_hot_coolant_cut_limit_1 | f32 | 120 | same | **it** > [6350] | `0x01278C` ac_hot_coolant_cut |
| `0x0C0290` | ac_hot_coolant_cut_limit_2 | f32 | 120 | same | **it** > [6350] | `0x01278C` ac_hot_coolant_cut |
| `0x0C0354` | front_o2_use_limit | u8 | 0 | same | **it** = -1 | `0x012928` front_o2_use_permit |
| `0x0C0356` | front_o2_heater_duty_limit_high | u16 | 234 | same | [5C64] >= **it** | `0x012B16` front_o2_heater_duty |
| `0x0C0358` | front_o2_heater_mode_passes_since_front_sensor_limit | u16 | 31 | same | [5C68] > **it** | `0x0129E6` front_o2_heater_mode |
| `0x0C035A` | front_o2_heater_mode_front_sensor_heater_ready_limit | u16 | 125 | same | [5C40] >= **it** | `0x0129E6` front_o2_heater_mode |
| `0x0C035C` | front_o2_heater_pedal_stop_seconds_since_start_limit | u16 | 195 | same | [67EE] >= **it** | `0x013108` front_o2_heater_pedal_stop |
| `0x0C035E` | front_o2_heater_pedal_stop_heater_passes_since_pedal_limit_low | u16 | 63 | same | [5C66] >= **it** | `0x013108` front_o2_heater_pedal_stop |
| `0x0C0360` | front_o2_heater_pedal_stop_heater_passes_since_pedal_limit_high | u16 | 1125 | same | [5C66] > **it** | `0x013108` front_o2_heater_pedal_stop |
| `0x0C0364` | front_o2_use_battery_limit_low | f32 | 9 | same | **it** > [4130] | `0x012928` front_o2_use_permit |
| `0x0C0368` | front_o2_use_battery_limit_high | f32 | 16 | same | **it** > [4130] | `0x012928` front_o2_use_permit |
| `0x0C036C` | front_o2_use_coolant_limit | f32 | -40 | same | **it** > [6350] | `0x012928` front_o2_use_permit |
| `0x0C0370` | front_o2_heater_duty_front_sensor_ohms_now_limit_1 | f32 | 45 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C0374` | front_o2_heater_duty_front_sensor_ohms_now_limit_2 | f32 | 50 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C0378` | front_o2_heater_duty_front_sensor_ohms_now_limit_3 | f32 | 44 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C037C` | front_o2_heater_duty_front_sensor_ohms_now_limit_4 | f32 | 49 | same | **it** > [40C0] | `0x012B16` front_o2_heater_duty |
| `0x0C0380` | front_o2_heater_duty_front_heater_duty_wanted_floor | f32 | 1 | same | [5C10] = max(([5C20] * [5C54]), **it**) | `0x012B16` front_o2_heater_duty |
| `0x0C0384` | front_o2_heater_duty_value | f32 | 3 | same | [5C18] = limit(([5C14] + ([40C8] - 31) * -**it**), -100 to 1600) or ?<br>[5C10] = (([5C18] + ([40C8] - 31) * **it**) + ([5C4C] - [40C8]) * 0.75) or ? | `0x012B16` front_o2_heater_duty |
| `0x0C0388` | front_o2_heater_duty_step_down | f32 | 31 | same | [5C18] = limit(([5C14] + ([40C8] - **it**) * -3), -100 to 1600) or ?<br>[5C10] = (([5C18] + ([40C8] - **it**) * 3) + ([5C4C] - [40C8]) * 0.75) or ? | `0x012B16` front_o2_heater_duty |
| `0x0C038C` | front_o2_heater_duty_factor | f32 | 0.1 | same | ([5C18] + ([40C8] - 31) * **it**) | `0x012B16` front_o2_heater_duty |
| `0x0C0390` | front_o2_heater_duty_front_heater_duty_wanted_factor | f32 | 0.75 | same | [5C10] = (([5C18] + ([40C8] - 31) * 3) + ([5C4C] - [40C8]) * **it**) or ? | `0x012B16` front_o2_heater_duty |
| `0x0C0394` | front_o2_heater_duty_front_heater_duty_wanted_smoothing | f32 | 0.25 | same | smooth([5C10], [5C14], **it**) | `0x012B16` front_o2_heater_duty |
| `0x0C0398` | front_o2_heater_duty_limit_low | f32 | 1 | same | [5C1C] > smooth([5C10], [5C14], **it**)<br>smooth([5C10], [5C14], **it**) > 0 | `0x012B16` front_o2_heater_duty |
| `0x0C03A8` | front_o2_dry_grams_wanted_value | f32 | 1625 | same | [5C3C] = **it**<br>[20B0] = **it** | `0x012F84` front_o2_dry_grams_wanted<br>`0x013274` front_o2_kept_defaults |
| `0x0C03AC` | front_o2_use_front_o2_resistance_ohms_limit | f32 | 46 | same | **it** > [40C8] | `0x012928` front_o2_use_permit |
| `0x0C03B0` | front_o2_heater_output_front_heater_duty_at_start_step_up | f32 | 0.6 | same | [5C2C] = min(([5C2C] + **it**), 100) | `0x012EBE` front_o2_heater_output |
| `0x0C03B4` | front_o2_heater_pedal_stop_pedal_change_32ms_limit | f32 | 0.5 | same | **it** > [5C34] | `0x013108` front_o2_heater_pedal_stop |
| `0x0C03B8` | front_o2_heater_pedal_stop_limit_high | f32 | 36 | same | **it** > [64D8] | `0x013108` front_o2_heater_pedal_stop |
| `0x0C03BC` | front_o2_heater_pedal_stop_limit_low | f32 | 20 | same | **it** > [5C30] | `0x013108` front_o2_heater_pedal_stop |
| `0x0C0BAC` | wastegate_duty_limit | u8 | 0 | same | **it** = 0 | `0x013D58` wastegate_duty |
| `0x0C0BB0` | wastegate_duty_runner_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x01383C` wastegate_duty_runner |
| `0x0C0BB4` | wastegate_duty_runner_wastegate_duty_pct_value | f32 | 0 | same | [5C98] = **it** | `0x01383C` wastegate_duty_runner |
| `0x0C0BB8` | wastegate_duty_wg_duty_cap_floor | f32 | 100 | same | [5CBC] = max(([5CC0] - 0), **it**) | `0x013D58` wastegate_duty |
| `0x0C0BBC` | wastegate_duty_wg_duty_cap_step_down | f32 | 0 | same | [5CBC] = max(([5CC0] - **it**), 100) | `0x013D58` wastegate_duty |
| `0x0C0BC0` | wastegate_duty_wg_duty_cap_step_up | f32 | 0 | same | [5CBC] = min(([5CC0] + **it**), [5CB4]) | `0x013D58` wastegate_duty |
| `0x0C0BC4` | wastegate_duty_wg_duty_second_ceiling_step_up | f32 | 0 | same | [5CE0] = min(([5CE0] + **it**), [5CDC]) | `0x013D58` wastegate_duty |
| `0x0C0C04` | target_boost_final_target_boost_mmhg_absolute_value | f32 | 1260 | same | [5CA8] = **it** or (((([5CE8] * [5CF0]) * [5CEC]) * [5CF4]) * [5CF8]) | `0x0139F0` target_boost_final |
| `0x0C0C10` | target_boost_gear_factor_target_boost_first_gear_step_down | f32 | 1 | same | [5CFC] = max(([5CFC] - **it**), 1) or ?<br>returns max(([5CFC] - **it**), 1) or ? | `0x013B1A` target_boost_gear_factor |
| `0x0C148C` | msg_rpm_near_resume_limit | u8 | 0 | same | **it** = 90<br>returns **it** or [7C9D] or table 0AAA40 | `0x015672` msg_below_cut_resume_5DD9 |
| `0x0C148F` | can_tx_0x600_pack_limit | u8 | 90 | same | **it** = 90 | `0x014A18` can_tx_0x600_pack |
| `0x0C1492` | start_delay_counter_189_calls_limit | u8 | 190 | same | ? >= **it** | `0x0166BA` start_delay_counter_189_calls |
| `0x0C1493` | can_pack_const_42_msg600_constant_42_value_1 | u8 | 42 | same | [5D23] = **it** or 42 | `0x015A06` can_pack_const_42 |
| `0x0C1494` | can_pack_const_42_msg600_constant_42_value_2 | u8 | 42 | same | [5D23] = 42 or **it** | `0x015A06` can_pack_const_42 |
| `0x0C1495` | shift_hint_done_gear_steady_limit | u8 | 0 | same | [6812] >= **it** | `0x0158EC` shift_hint_done |
| `0x0C1496` | can_0x600_bit1_indicator_can_600_indicator_hold_value | u8 | 20 | same | [5D24] = **it** or ([5D24] + -1) or 0 | `0x015AD2` can_0x600_bit1_indicator |
| `0x0C1497` | gear_set_choose_limit | u8 | 63 | same | **it** >= -128<br>[5FB4] >= (**it** + 128)<br>? > (128 - **it**) or 0 | `0x01856A` gear_set_choose |
| `0x0C1498` | can514_620_read_blower_level_from_514_limit | u8 | 3 | same | [5EF8] or **it** or 1 or 0 > 7 | `0x016FAA` can514_620_read |
| `0x0C1499` | rx620_blower_select_limit | u8 | 0 | same | **it** = 0 | `0x017A46` rx620_blower_select |
| `0x0C149A` | can514_620_read_rx514_equipment_a_yes_count_limit | u8 | 30 | same | [5F08] >= **it**<br>[5F09] >= **it**<br>[5F0A] >= **it** | `0x016FAA` can514_620_read |
| `0x0C149B` | can514_620_init_msg_start_wait_passes_value | u8 | 250 | same | [5EF5] = **it** | `0x017758` can514_620_init |
| `0x0C149E` | msg_cold_start_cold_start_passes_limit | u16 | 15375 | same | [5D74] >= **it** | `0x014F8E` msg_cold_start |
| `0x0C14A2` | sidrive_reset_flag_sidrive_reset_passes_limit | u16 | 20 | same | [5DEC] >= **it** | `0x015D58` sidrive_reset_flag |
| `0x0C14A4` | sidrive_reset_flag_pedal_released_passes_limit | u16 | 0 | same | [5E3C] >= **it** | `0x015D58` sidrive_reset_flag |
| `0x0C14A6` | can_bus_fault_watch_ignition_on_passes_limit_low | u16 | 1000 | same | [5E46] >= **it**<br>[5E46] >= 5000 or **it** | `0x016580` can_bus_fault_watch |
| `0x0C14A8` | can_bus_fault_watch_network_trouble_passes_limit | u16 | 436 | same | [5E4A] >= **it** | `0x016580` can_bus_fault_watch |
| `0x0C14AA` | crank_request_hold_passes_after_start_request_limit | u16 | 377 | same | [5E20] > **it** | `0x0163A6` crank_request_hold |
| `0x0C14AC` | shift_hint_state_shift_hint_steady_passes_limit | u16 | 250 | same | [5DC2] >= **it** | `0x015924` shift_hint_state |
| `0x0C14AE` | shift_hint_state_shift_hint_on_passes_limit | u16 | 375 | same | [5DC0] >= **it** | `0x015924` shift_hint_state |
| `0x0C14B4` | torque_asked_with_pressure_term_f32_map_excess_factor | f32 | 0.26 | same | [5D94] = max((([620C] - [5CA8]) * **it**), 0)<br>returns max((([620C] - [5CA8]) * **it**), 0) or ? | `0x014DEE` torque_asked_with_pressure_term |
| `0x0C14B8` | msg_very_cold_coolant_limit_1 | f32 | -40 | same | **it** > [6350] | `0x0150D0` msg_very_cold_check |
| `0x0C14BC` | msg_very_cold_coolant_limit_2 | f32 | -40 | same | **it** > [6350] | `0x0150D0` msg_very_cold_check |
| `0x0C14C0` | msg_cold_start_coolant_limit_1 | f32 | 35 | same | **it** > [6354] | `0x014F8E` msg_cold_start |
| `0x0C14C4` | msg_cold_start_coolant_limit_2 | f32 | 15 | same | **it** > [6354] | `0x014F8E` msg_cold_start |
| `0x0C14C8` | msg_cold_start_coolant_limit_3 | f32 | 5 | same | **it** > ([6350] - [6354]) | `0x014F8E` msg_cold_start |
| `0x0C14CC` | msg_cold_start_coolant_limit_4 | f32 | 10 | same | **it** > ([6350] - [6354]) | `0x014F8E` msg_cold_start |
| `0x0C14E4` | msg_warm_coasting_coolant_limit | f32 | 56 | same | **it** > [6350] | `0x015D30` msg_warm_coasting |
| `0x0C14E8` | msg_warm_coasting_pedal_limit | f32 | 1 | same | **it** > [64D8] | `0x015D30` msg_warm_coasting |
| `0x0C14EC` | sidrive_reset_count_pedal_limit | f32 | 120 | same | **it** > [64D8] | `0x015DB6` sidrive_reset_count |
| `0x0C14F0` | speed_change_msg_speed_last_pass_smoothing | f32 | 1 | same | [5DE4] = smooth([65FC], [5DE4], **it**)<br>returns smooth([65FC], [5DE4], **it**) | `0x015EAC` speed_change_step |
| `0x0C150C` | sidrive_reset_count_speed_change_limit_1 | f32 | -300 | same | -300 or -300 or -300 or **it** > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1510` | sidrive_reset_count_speed_change_limit_2 | f32 | 0 | same | 0 or 0 or 0 or **it** > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1514` | sidrive_reset_count_speed_change_limit_3 | f32 | -300 | same | -300 or -300 or **it** or -300 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1518` | sidrive_reset_count_speed_change_limit_4 | f32 | 0 | same | 0 or 0 or **it** or 0 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C151C` | sidrive_reset_count_speed_change_limit_5 | f32 | -300 | same | -300 or **it** or -300 or -300 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1520` | sidrive_reset_count_speed_change_limit_6 | f32 | 0 | same | 0 or **it** or 0 or 0 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1524` | sidrive_reset_count_speed_change_limit_7 | f32 | -300 | same | **it** or -300 or -300 or -300 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C1528` | sidrive_reset_count_speed_change_limit_8 | f32 | 0 | same | **it** or 0 or 0 or 0 > [5DE8] | `0x015DB6` sidrive_reset_count |
| `0x0C152C` | battery_low_limit_low | f32 | 9 | same | **it** > [4130] | `0x016558` battery_low |
| `0x0C1530` | battery_low_limit_high | f32 | 9.5 | same | **it** > [4130] | `0x016558` battery_low |
| `0x0C1534` | msg_cold_coolant_limit | f32 | 10 | same | **it** > [6350] | `0x014E8A` msg_cold_check |
| `0x0C1538` | torque_cap_not_able_coolant_margin_low | f32 | 139 | same | hysteresis([6350], 140, (140 - **it**)) = 1<br>[5D9E] = ? | `0x01511C` torque_cap_not_able_check |
| `0x0C153C` | torque_cap_not_able_coolant_margin_high | f32 | 140 | same | hysteresis([6350], **it**, (**it** - 139)) = 1<br>[5D9E] = ? | `0x01511C` torque_cap_not_able_check |
| `0x0C1540` | coolant_very_cold_limit_low | f32 | -40 | same | **it** > [6350] | `0x0164BA` coolant_very_cold_check |
| `0x0C1544` | coolant_very_cold_limit_high | f32 | -39 | same | **it** > [6350] | `0x0164BA` coolant_very_cold_check |
| `0x0C1548` | rpm_too_low_limit_low | f32 | 1350 | same | **it** > [6624] | `0x0164DC` rpm_too_low_check |
| `0x0C154C` | rpm_too_low_limit_high | f32 | 1375 | same | **it** > [6624] | `0x0164DC` rpm_too_low_check |
| `0x0C1550` | cylinder_cut_not_able_coolant_margin_low | f32 | -40 | same | hysteresis([6350], -39, (-39 - **it**)) = 1 | `0x0152A4` cylinder_cut_not_able_set |
| `0x0C1554` | cylinder_cut_not_able_coolant_margin_high | f32 | -39 | same | hysteresis([6350], **it**, (**it** - -40)) = 1 | `0x0152A4` cylinder_cut_not_able_set |
| `0x0C1558` | coolant_cold_limit_low | f32 | -5 | same | **it** > [6350] | `0x0164FE` coolant_cold_check |
| `0x0C155C` | coolant_cold_limit_high | f32 | 0 | same | **it** > [6350] | `0x0164FE` coolant_cold_check |
| `0x0C1560` | cylinder_cut_not_able_manifold_pressure_margin_low | f32 | 1700 | same | hysteresis([620C], 1720, (1720 - **it**)) = 1 | `0x0152A4` cylinder_cut_not_able_set |
| `0x0C1564` | cylinder_cut_not_able_manifold_pressure_margin_high | f32 | 1720 | same | hysteresis([620C], **it**, (**it** - 1700)) = 1 | `0x0152A4` cylinder_cut_not_able_set |
| `0x0C1568` | cylinder_cut_not_able_torque_cap_percent_margin_low | f32 | 99.2 | same | hysteresis([7D04], 99.61, (99.61 - **it**)) = 1<br>[5DA3] = ? | `0x0152A4` cylinder_cut_not_able_set |
| `0x0C156C` | cylinder_cut_not_able_torque_cap_percent_margin_high | f32 | 99.61 | same | hysteresis([7D04], **it**, (**it** - 99.2)) = 1<br>[5DA3] = ? | `0x0152A4` cylinder_cut_not_able_set |
| `0x0C1570` | shift_hint_rpm_shift_hint_rpm_by_load_value | f32 | 1 | same | [5E34] = table 0AAA4C or ?<br>[5DCC] = ([63F8] * **it**) or [5DCC] or ([63F8] * (**it** or 1)) or ? | `0x015820` shift_hint_rpm |
| `0x0C157C` | shift_hint_rpm_load_number_1 | f32 | 1 | same | ([63F8] * (1 or 1 or 1 or **it**)) | `0x015820` shift_hint_rpm |
| `0x0C1580` | shift_hint_rpm_load_number_2 | f32 | 1 | same | ([63F8] * (1 or 1 or **it** or 1)) | `0x015820` shift_hint_rpm |
| `0x0C1584` | shift_hint_rpm_shift_hint_load_value | f32 | 1 | same | [5DCC] = ([63F8] * 1) or [5DCC] or ([63F8] * (1 or **it**)) or ? | `0x015820` shift_hint_rpm |
| `0x0C1588` | shift_hint_rpm_shift_hint_on_rpm_step_down | f32 | 1 | same | [5DC4] = [5E34] or max(([5DC4] - **it**), [5E34]) or [5DC4]<br>[5DC8] = ([5E34] - [5E38]) or (([5E34] or max(([5DC4] - **it**), [5E34])) - [5E38]) or ? | `0x015820` shift_hint_rpm |
| `0x0C158C` | shift_hint_state_speed_limit | f32 | 10 | same | **it** > [65FC] | `0x015924` shift_hint_state |
| `0x0C1590` | can_0x600_bit1_indicator_speed_limit | f32 | 107 | same | **it** > [65FC] | `0x015AD2` can_0x600_bit1_indicator |
| `0x0C1594` | msg_plate_percent_plate_idle_opening_value | f32 | 2 | same | [5D64] = **it** | `0x01539C` msg_plate_percent |
| `0x0C159C` | wheel_speeds_scale_brake_unit_speed_1_value | f32 | 1 | same | [5FA0] = ([5F64] * 1.039) or ([5F64] * (1.039 or **it**))<br>[5FA4] = ([5F68] * 1.039) or ([5F68] * (1.039 or **it**))<br>[5FA8] = ([5F6C] * 1.039) or ([5F6C] * (1.039 or **it**)) | `0x01846A` wheel_speeds_scale |
| `0x0C15A0` | can514_620_read_battery_limit | f32 | 8 | same | **it** > [4130] | `0x016FAA` can514_620_read |
| `0x0C21AC` | cruise_speed_and_error_limit_1 | u8 | 8 | same | **it** > 20 | `0x018DC0` cruise_speed_and_error |
| `0x0C21AD` | cruise_speed_and_error_cruise_speed_disagree_looks_limit | u8 | 30 | same | [606C] >= **it** | `0x018DC0` cruise_speed_and_error |
| `0x0C21AE` | cruise_init_records_and_window_limit | u8 | 2 | same | **it** = 0<br>**it** = 1<br>**it** = 2 | `0x0190B0` cruise_init_records_and_window |
| `0x0C21AF` | cruise_gain_climb_limit | u8 | 0 | same | **it** = 1 | `0x019460` cruise_gain_climb |
| `0x0C21B0` | cruise_gain_and_integrator_limit | u8 | 1 | same | **it** = 0 | `0x01991A` cruise_gain_and_integrator |
| `0x0C21B1` | cruise_speed_rise_cruise_speed_jump_looks_limit | u8 | 10 | same | [6152] > **it** | `0x01A50C` cruise_speed_rise_check |
| `0x0C21B2` | cruise_speed_rise_cruise_rise_counter_limit | u8 | 10 | same | [6153] > **it** | `0x01A50C` cruise_speed_rise_check |
| `0x0C21B3` | cruise_set_speeds_argument_1 | u8 | 5 | same | argument r5 of 0x01B7C4: **it** | `0x01AF24` cruise_set_speeds_update |
| `0x0C21B4` | cruise_set_speeds_argument_2 | u8 | 5 | same | argument r5 of 0x01B7C4: **it**<br>(0x01B7C4() + **it**) | `0x01AF24` cruise_set_speeds_update |
| `0x0C21B5` | cruise_set_speeds_argument_3 | u8 | 5 | same | argument r5 of 0x01B7C4: **it** | `0x01AF24` cruise_set_speeds_update |
| `0x0C21B6` | cruise_lamps_limit | u8 | 1 | same | **it** = 1 | `0x01BAB0` cruise_lamps |
| `0x0C21B8` | can514_620_read_rx514_cruise_unit_bit_one_limit | u8 | 10 | same | [5F0C] >= **it**<br>[5F0D] >= **it**<br>[5F10] >= **it** | `0x016FAA` can514_620_read |
| `0x0C21B9` | option_number_load_option_number_2_value | u8 | 2 | same | [5EDA] = **it** | `0x017A72` option_number_load |
| `0x0C21C0` | cruise_speed_and_error_cruise_speed_call_divider_limit | u16 | 4 | same | [606A] >= **it**<br>[6188] >= **it** | `0x018DC0` cruise_speed_and_error<br>`0x01A50C` cruise_speed_rise_check |
| `0x0C21C2` | cruise_stalk_bits_stalk_in_range_passes_limit | u16 | 3 | same | [5FEC] >= **it** | `0x01871E` cruise_stalk_bits |
| `0x0C21C4` | cruise_main_debounce_cruise_main_pressed_passes_limit | u16 | 6 | same | [5FDA] >= **it** | `0x0187B0` cruise_main_debounce |
| `0x0C21C6` | cruise_rearm_delays_cruise_rearm_passes_limit | u16 | 38 | same | [5FDC] >= **it** | `0x0187F0` cruise_rearm_delays |
| `0x0C21C8` | cruise_rearm_delays_passes_since_resume_request_limit | u16 | 38 | same | [5FDE] >= **it** | `0x0187F0` cruise_rearm_delays |
| `0x0C21CA` | cruise_button_debounce_cruise_brake_held_passes_limit | u16 | 2 | same | [5FE4] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21CC` | cruise_button_debounce_cruise_brake_contact_2_held_limit | u16 | 2 | same | [5FE6] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21CE` | cruise_button_debounce_cruise_clutch_held_passes_limit | u16 | 2 | same | [5FE8] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D0` | cruise_button_debounce_cruise_neutral_held_passes_limit | u16 | 6 | same | [5FEE] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D2` | cruise_button_debounce_cruise_set_pressed_passes_limit | u16 | 3 | same | [5FE0] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D4` | cruise_button_debounce_cruise_resume_button_held_limit | u16 | 3 | same | [5FE2] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D6` | cruise_button_debounce_distance_button_pressed_limit | u16 | 3 | same | [5FEA] >= **it** | `0x01895A` cruise_button_debounce |
| `0x0C21D8` | cruise_buttons_released_cruise_buttons_free_passes_limit | u16 | 3 | same | [5FF0] >= **it** | `0x018BD2` cruise_buttons_released_check |
| `0x0C21DA` | cruise_flags_and_16pass_scheduler_cruise_half_a_passes_left_value | u16 | 16 | same | [6114] = **it** | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C21DC` | cruise_gain_climb_target_steady_passes_a_limit | u16 | 375 | same | [611A] >= **it** | `0x019460` cruise_gain_climb |
| `0x0C21DE` | cruise_flags_and_16pass_scheduler_cruise_half_b_passes_left_value | u16 | 16 | same | [6116] = **it** | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C21E0` | cruise_gain_and_integrator_target_steady_passes_b_limit | u16 | 375 | same | [611C] >= **it** | `0x01991A` cruise_gain_and_integrator |
| `0x0C21E2` | cruise_flags_and_16pass_scheduler_cruise_no_vacuum_passes_limit | u16 | 375 | same | [6122] >= **it** | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C21E4` | cruise_flags_and_16pass_scheduler_cruise_target_steady_passes_limit | u16 | 375 | same | [6124] >= **it** | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C21E6` | cruise_gain_and_integrator_cruise_sum_full_passes_limit | u16 | 125 | same | [611E] >= **it** | `0x01991A` cruise_gain_and_integrator |
| `0x0C21E8` | cruise_output_stage_runner_cruise_output_countdown_value | u16 | 1 | same | [6118] = **it** | `0x0193F0` cruise_output_stage_runner |
| `0x0C21EA` | hold_power_rate_limit_passes_since_pedal_pressed_limit | u16 | 63 | same | [6120] >= **it** | `0x019D7A` hold_power_rate_limit |
| `0x0C21EC` | cruise_driver_override_limit | u16 | 0 | same | **it** = 0 | `0x01A1B8` cruise_driver_override_check |
| `0x0C21EE` | cruise_override_too_long_driver_override_passes_limit | u16 | 9375 | same | [6148] >= **it** | `0x01A220` cruise_override_too_long_check |
| `0x0C21F0` | cruise_override_too_long_limit | u16 | 0 | same | **it** = 0 | `0x01A220` cruise_override_too_long_check |
| `0x0C21F2` | cruise_speed_off_target_count_limit_1 | u16 | 0 | same | **it** = 0 | `0x01A2B0` cruise_speed_off_target_count |
| `0x0C21F4` | cruise_speed_off_target_cruise_deviation_counter_limit | u16 | 9375 | same | [614A] >= **it**<br>[6170] = ? | `0x01A31C` cruise_speed_off_target_check |
| `0x0C21F6` | cruise_button_stuck_check_passes_with_on_limit | u16 | 8 | same | [8C98] > **it** | `0x01A32E` cruise_button_stuck_check_step |
| `0x0C21F8` | cruise_button_stuck_check_no_crank_request_passes_limit | u16 | 20 | same | [617C] > **it** | `0x01A32E` cruise_button_stuck_check_step |
| `0x0C21FA` | cruise_button_stuck_check_cruise_stuck_button_passes_limit | u16 | 19 | same | [6150] >= **it**<br>[617E] >= **it**<br>[6180] >= **it** | `0x01A32E` cruise_button_stuck_check_step |
| `0x0C21FC` | cruise_unit_braking_hold_cruise_unit_no_braking_limit | u16 | 125 | same | [6196] > **it** | `0x01A60E` cruise_unit_braking_hold |
| `0x0C21FE` | cruise_hold_buttons_set_button_passes_limit | u16 | 38 | same | [614C] >= **it** | `0x01AB1A` cruise_hold_buttons |
| `0x0C2200` | cruise_hold_buttons_resume_button_passes_limit | u16 | 38 | same | [614E] >= **it** | `0x01AB1A` cruise_hold_buttons |
| `0x0C2202` | cruise_set_speeds_set_speed_down_repeat_limit | u16 | 15 | same | [618E] >= **it**<br>[6190] >= **it** | `0x01AF24` cruise_set_speeds_update |
| `0x0C2204` | cruise_set_speeds_set_held_repeat_limit | u16 | 15 | same | [618A] >= **it** | `0x01AF24` cruise_set_speeds_update |
| `0x0C2206` | cruise_set_speeds_resume_held_repeat_limit | u16 | 15 | same | [618C] >= **it** | `0x01AF24` cruise_set_speeds_update |
| `0x0C2208` | cruise_set_speeds_set_speed_retake_passes_unit_limit | u16 | 1 | same | [6194] >= **it**<br>[6192] >= **it** | `0x01AF24` cruise_set_speeds_update |
| `0x0C220A` | cruise_target_speed_follow_limit_low | u16 | 0 | same | **it** = 255 | `0x01B828` cruise_target_speed_follow |
| `0x0C220C` | cruise_target_speed_follow_cruise_target_move_passes_limit_low | u16 | 1 | same | [61B4] >= **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C220E` | cruise_target_speed_follow_cruise_target_move_passes_limit_high | u16 | 16 | same | [61B4] >= **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C2210` | cruise_lamps_cruise_lamp_ignition_passes_limit | u16 | 375 | same | [61BE] > **it** | `0x01BAB0` cruise_lamps |
| `0x0C2212` | cruise_lamps_cruise_lamp_blink_passes_limit | u16 | 125 | same | [61BA] >= **it** | `0x01BAB0` cruise_lamps |
| `0x0C2214` | cruise_outside_fault_passes_with_on_limit | u16 | 125 | same | [8C98] > **it** | `0x01BC4C` cruise_outside_fault_check |
| `0x0C2216` | cruise_outside_fault_cruise_unit_fault_passes_limit | u16 | 125 | same | [61C6] >= **it** | `0x01BC4C` cruise_outside_fault_check |
| `0x0C2228` | can_bus_fault_watch_ignition_on_passes_limit_high | u16 | 5000 | same | [5E46] >= **it** or 1000 | `0x016580` can_bus_fault_watch |
| `0x0C222A` | can_bus_fault_watch_run_passes_limit | u16 | 750 | same | [67EC] >= **it** | `0x016580` can_bus_fault_watch |
| `0x0C2240` | cruise_speed_and_error_brake_unit_speed_1_factor | f32 | 1.06 | same | 30 > smooth(([5FA0] * **it**), [6000], table 0AADCC)<br>265 > smooth(([5FA0] * **it**), [6000], table 0AADCC)<br>-0.1 > (smooth(([5FA0] * **it**), [6000], table 0AADCC) - ?) | `0x018DC0` cruise_speed_and_error |
| `0x0C2244` | cruise_speed_and_error_cruise_speed_unsmoothed_value | f32 | 1.06 | same | [605C] = ([5FA0] * 1.06) or ([5FA0] * (1.06 or **it**)) or ? | `0x018DC0` cruise_speed_and_error |
| `0x0C2248` | cruise_speed_and_error_limit_2 | f32 | 30 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C224C` | cruise_speed_and_error_limit_3 | f32 | 265 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C2250` | cruise_speed_and_error_limit_4 | f32 | -0.1 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C2254` | cruise_speed_and_error_limit_5 | f32 | 0.1 | same | **it** > ? | `0x018DC0` cruise_speed_and_error |
| `0x0C2258` | cruise_speed_and_error_cruise_speed_change_smoothed_smoothing | f32 | 0.1 | same | [6054] = smooth([6050], [6054], **it**) | `0x018DC0` cruise_speed_and_error |
| `0x0C225C` | cruise_speed_and_error_brake_unit_speed_1_limit | f32 | 10 | same | **it** > \|[5FA0] - [6058]\| | `0x018DC0` cruise_speed_and_error |
| `0x0C2260` | cruise_speed_and_error_cruise_rpm_smoothed_smoothing | f32 | 0.1 | same | [6064] = limit(smooth([6624], [6064], **it**), 1500 to 8000) | `0x018DC0` cruise_speed_and_error |
| `0x0C2264` | cruise_speed_and_error_cruise_rpm_smoothed_floor | f32 | 1500 | same | [6064] = limit(smooth([6624], [6064], 0.1), **it** to 8000) | `0x018DC0` cruise_speed_and_error |
| `0x0C2268` | cruise_speed_and_error_cruise_rpm_smoothed_ceiling | f32 | 8000 | same | [6064] = limit(smooth([6624], [6064], 0.1), 1500 to **it**) | `0x018DC0` cruise_speed_and_error |
| `0x0C226C` | cruise_flags_and_16pass_scheduler_cruise_target_speed_limit_1 | f32 | 0.05 | same | **it** > \|[61B0] - [6100]\| | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C2270` | cruise_gain_climb_cruise_speed_limit_1 | f32 | 0 | same | **it** > ([5FFC] - [61B0]) | `0x019460` cruise_gain_climb |
| `0x0C2274` | cruise_gain_climb_cruise_speed_change_smoothed_limit_low | f32 | -0.3 | same | **it** > [6054] | `0x019460` cruise_gain_climb |
| `0x0C2278` | cruise_gain_climb_cruise_speed_limit_2 | f32 | 0 | same | **it** > -([5FFC] - [61B0]) | `0x019460` cruise_gain_climb |
| `0x0C227C` | cruise_gain_climb_cruise_speed_change_smoothed_limit_high | f32 | 0.1 | same | **it** > [6054] | `0x019460` cruise_gain_climb |
| `0x0C2280` | cruise_gain_climb_cruise_climb_factor_smoothing_1 | f32 | 0.125 | same | [6070] = smooth([60F0], [6070], **it**) or smooth(1, [6070], 0.042) or ? | `0x019460` cruise_gain_climb |
| `0x0C2284` | cruise_gain_climb_cruise_climb_factor_smoothing_2 | f32 | 0.042 | same | [6070] = smooth([60F0], [6070], 0.125) or smooth(1, [6070], **it**) or ? | `0x019460` cruise_gain_climb |
| `0x0C2288` | cruise_gain_factor_lag_cruise_hold_gain_factor_lag_smoothing | f32 | 0.75 | same | [60B0] = smooth([60C8], [60B0], **it**)<br>returns smooth([60C8], [60B0], **it**) | `0x019566` cruise_gain_factor_lag |
| `0x0C228C` | cruise_proportional_term_cruise_prop_term_floor | f32 | -320 | same | [6090] = limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), **it** to 320)<br>returns limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), **it** to 320) or ? | `0x01962C` cruise_proportional_term |
| `0x0C2290` | cruise_proportional_term_cruise_prop_term_ceiling | f32 | 320 | same | [6090] = limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), -320 to **it**)<br>returns limit((((([60C4] * [60B0]) * [60CC]) * [60D0]) * [6070]), -320 to **it**) or ? | `0x01962C` cruise_proportional_term |
| `0x0C2294` | cruise_target_step_power_cruise_road_load_limit_high | f32 | 8.1 | same | ([6094] - [60BC]) > **it** | `0x019720` cruise_power_step |
| `0x0C2298` | cruise_target_step_power_cruise_speed_limit_1 | f32 | 1 | same | -([5FFC] - [61B0]) > **it** | `0x019720` cruise_power_step |
| `0x0C229C` | cruise_target_step_power_cruise_speed_limit_2 | f32 | 1 | same | ([5FFC] - [61B0]) > **it** | `0x019720` cruise_power_step |
| `0x0C22A0` | cruise_target_step_power_cruise_road_load_limit_low | f32 | 8 | same | ([6094] - [6080]) > **it** | `0x019720` cruise_power_step |
| `0x0C22A4` | cruise_target_step_power_cruise_speed_limit_3 | f32 | 1 | same | **it** > -([5FFC] - [61B0]) | `0x019720` cruise_power_step |
| `0x0C22A8` | cruise_target_step_power_cruise_speed_limit_4 | f32 | 1 | same | **it** > ([5FFC] - [61B0]) | `0x019720` cruise_power_step |
| `0x0C22AC` | cruise_target_step_power_cruise_step_power_factor_1 | f32 | 0 | same | [6098] = (**it** * [60D4]) | `0x019720` cruise_power_step |
| `0x0C22B0` | cruise_target_step_power_cruise_step_power_factor_2 | f32 | 0 | same | [6098] = (**it** * [60D4]) | `0x019720` cruise_power_step |
| `0x0C22B4` | cruise_flags_and_16pass_scheduler_cruise_target_speed_limit_2 | f32 | 0.05 | same | **it** > \|[61B0] - [6100]\| | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C22B8` | cruise_gain_and_integrator_cruise_target_speed_limit_1 | f32 | 0 | same | **it** > -([61B0] - [5FFC]) | `0x01991A` cruise_gain_and_integrator |
| `0x0C22BC` | cruise_gain_and_integrator_cruise_speed_change_smoothed_limit_low | f32 | -0.3 | same | **it** > [6054] | `0x01991A` cruise_gain_and_integrator |
| `0x0C22C0` | cruise_gain_and_integrator_cruise_target_speed_limit_2 | f32 | 0 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` cruise_gain_and_integrator |
| `0x0C22C4` | cruise_gain_and_integrator_cruise_speed_change_smoothed_limit_high | f32 | 0.1 | same | **it** > [6054] | `0x01991A` cruise_gain_and_integrator |
| `0x0C22C8` | cruise_gain_and_integrator_cruise_gain_G_rec_smoothing_1 | f32 | 0.125 | same | [6078] = smooth([60F4], [6078], **it**) or smooth(1, [6078], 0.2) or ? | `0x01991A` cruise_gain_and_integrator |
| `0x0C22CC` | cruise_gain_and_integrator_cruise_gain_G_rec_smoothing_2 | f32 | 0.2 | same | [6078] = smooth([60F4], [6078], 0.125) or smooth(1, [6078], **it**) or ? | `0x01991A` cruise_gain_and_integrator |
| `0x0C22D0` | cruise_flags_and_16pass_scheduler_cruise_target_speed_limit_3 | f32 | 0.5 | same | **it** > \|[61B0] - [6100]\| | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C22D4` | cruise_gain_and_integrator_cruise_target_speed_limit_3 | f32 | 0.5 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` cruise_gain_and_integrator |
| `0x0C22D8` | cruise_gain_and_integrator_hold_power_demand_limit_low | f32 | 0 | same | **it** > [6088]<br>[609C] = limit((([6090] + [6080]) * [60B4]), **it** to 320)<br>returns limit((([6090] + [6080]) * [60B4]), **it** to 320) or ? | `0x01991A` cruise_gain_and_integrator<br>`0x019D3E` cruise_demand_calc |
| `0x0C22DC` | cruise_gain_and_integrator_hold_power_demand_limit_high | f32 | 320 | same | **it** > [6088]<br>[609C] = limit((([6090] + [6080]) * [60B4]), 0 to **it**)<br>returns limit((([6090] + [6080]) * [60B4]), 0 to **it**) or ? | `0x01991A` cruise_gain_and_integrator<br>`0x019D3E` cruise_demand_calc |
| `0x0C22E0` | cruise_gain_and_integrator_cruise_target_speed_limit_4 | f32 | 0 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` cruise_gain_and_integrator |
| `0x0C22E4` | cruise_gain_and_integrator_cruise_target_speed_limit_5 | f32 | 0 | same | **it** > ([61B0] - [5FFC]) | `0x01991A` cruise_gain_and_integrator |
| `0x0C22E8` | cruise_gain_and_integrator_cruise_target_speed_limit_6 | f32 | 0 | same | **it** > \|[61B0] - [6104]\| | `0x01991A` cruise_gain_and_integrator |
| `0x0C22EC` | cruise_gain_and_integrator_cruise_setpoint_A_rec_limit | f32 | 0.05 | same | **it** > \|[20CC] - [61B0]\| | `0x01991A` cruise_gain_and_integrator |
| `0x0C22F0` | cruise_flags_and_16pass_scheduler_cruise_integrator_U_rec_limit | f32 | 320 | same | [6080] > **it** | `0x01912E` cruise_flags_and_16pass_scheduler |
| `0x0C22F4` | cruise_gain_and_integrator_cruise_integrator_U_rec_floor | f32 | 0 | same | [6080] = 0 or limit((0x019FF0() + [6110]), **it** to 320) or ? | `0x01991A` cruise_gain_and_integrator |
| `0x0C22F8` | cruise_gain_and_integrator_cruise_integrator_U_rec_ceiling | f32 | 320 | same | [6080] = 0 or limit((0x019FF0() + [6110]), 0 to **it**) or ? | `0x01991A` cruise_gain_and_integrator |
| `0x0C22FC` | hold_power_rate_limit_hold_power_demand_limit_1 | f32 | 0.5 | same | **it** > \|[6088] - [609C]\| | `0x019D7A` hold_power_rate_limit |
| `0x0C2300` | hold_power_rate_limit_hold_power_demand_limit_2 | f32 | 10 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2304` | hold_power_rate_limit_hold_power_demand_limit_3 | f32 | 0.5 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2308` | hold_power_rate_limit_hold_power_demand_limit_4 | f32 | 30 | same | **it** > ([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C230C` | hold_power_rate_limit_hold_power_demand_limit_5 | f32 | 2 | same | **it** > ([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2310` | hold_power_rate_limit_hold_power_demand_limit_6 | f32 | 10 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2314` | hold_power_rate_limit_hold_power_demand_limit_7 | f32 | 0.5 | same | **it** > -([6088] - [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2318` | hold_power_rate_limit_hold_power_demand_step_up_1 | f32 | 1 | same | ([6088] + **it**)<br>min(([6088] + **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C231C` | hold_power_rate_limit_hold_power_demand_step_up_2 | f32 | 0.6 | same | ([6088] + **it**)<br>min(([6088] + **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2320` | hold_power_rate_limit_hold_power_demand_step_down_1 | f32 | 4 | same | ([6088] - **it**)<br>max(([6088] - **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2324` | hold_power_rate_limit_hold_power_demand_step_down_2 | f32 | 0.8 | same | ([6088] - **it**)<br>max(([6088] - **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2328` | hold_power_rate_limit_hold_power_demand_step_up_3 | f32 | 1 | same | [6088] = 0 or min(([6088] + **it**), [609C]) or ? | `0x019D7A` hold_power_rate_limit |
| `0x0C232C` | hold_power_rate_limit_hold_power_demand_step_up_4 | f32 | 0.6 | same | ([6088] + **it**)<br>min(([6088] + **it**), [609C]) | `0x019D7A` hold_power_rate_limit |
| `0x0C2330` | cruise_torque_floor_cruise_torque_before_limit_number_1 | f32 | 350 | same | limit([610C], 0 to 350 or 350 or **it**) | `0x019F8E` cruise_torque_floor_calc |
| `0x0C2334` | cruise_torque_floor_ceiling | f32 | 350 | same | [60AC] = limit([610C], 0 to **it**) or ?<br>returns limit([610C], 0 to **it**) or ? | `0x019F8E` cruise_torque_floor_calc |
| `0x0C2338` | cruise_torque_floor_cruise_torque_before_limit_number_2 | f32 | 350 | same | limit([610C], 0 to 350 or **it** or 350) | `0x019F8E` cruise_torque_floor_calc |
| `0x0C233C` | cruise_speed_off_target_count_limit_2 | f32 | 15 | same | **it** > ([5FFC] - [61B0]) | `0x01A2B0` cruise_speed_off_target_count |
| `0x0C2340` | cruise_speed_off_target_count_limit_3 | f32 | 15 | same | **it** > -([5FFC] - [61B0]) | `0x01A2B0` cruise_speed_off_target_count |
| `0x0C2344` | cruise_speed_off_target_count_hold_power_demand_limit | f32 | 320 | same | [6088] > **it** | `0x01A2B0` cruise_speed_off_target_count |
| `0x0C2348` | cruise_speed_off_target_count_manifold_pressure_limit | f32 | 400 | same | **it** > [620C] | `0x01A2B0` cruise_speed_off_target_count |
| `0x0C234C` | cruise_speed_rise_limit | f32 | 1 | same | **it** > \|[5FFC] - [612C]\| | `0x01A50C` cruise_speed_rise_check |
| `0x0C2350` | cruise_speed_limits_load_cruise_set_speed_lowest_value_1 | f32 | 37 | same | [6134] = 37 or **it** | `0x01A694` cruise_speed_limits_load |
| `0x0C2354` | cruise_speed_limits_load_cruise_set_speed_lowest_value_2 | f32 | 37 | same | [6134] = **it** or 37 | `0x01A694` cruise_speed_limits_load |
| `0x0C2358` | cruise_speed_limits_load_cruise_set_speed_highest_value_1 | f32 | 144 | same | [6138] = 144 or **it** | `0x01A694` cruise_speed_limits_load |
| `0x0C235C` | cruise_speed_limits_load_cruise_set_speed_highest_value_2 | f32 | 144 | same | [6138] = **it** or 144 | `0x01A694` cruise_speed_limits_load |
| `0x0C2360` | cruise_unit_target_low_cruise_unit_target_speed_limit | f32 | 0 | same | **it** > [5F30]<br>[61B0] = limit([5F30], **it** to [20CC]) | `0x01A6B8` cruise_unit_target_low_check<br>`0x01B828` cruise_target_speed_follow |
| `0x0C2364` | hold_floor_rpm_limit | f32 | 6600 | same | **it** > [6624] | `0x01A7A4` hold_floor_permit |
| `0x0C2368` | hold_floor_rpm_change_limit | f32 | 200 | same | **it** > [6634] | `0x01A7A4` hold_floor_permit |
| `0x0C236C` | hold_floor_cruise_speed_limit_low | f32 | 32 | same | **it** > [5FFC] | `0x01A7A4` hold_floor_permit |
| `0x0C2370` | hold_floor_cruise_speed_limit_high | f32 | 255 | same | **it** > [5FFC] | `0x01A7A4` hold_floor_permit |
| `0x0C2374` | cruise_forget_set_speed_test_cruise_speed_limit | f32 | 0 | same | **it** > [5FFC] | `0x01A8F4` cruise_forget_set_speed_test |
| `0x0C2378` | cruise_speed_steps_load_cruise_set_speed_value_1 | f32 | 6.8 | same | [613C] = 6.8 or **it** | `0x01A946` cruise_speed_steps_load |
| `0x0C237C` | cruise_speed_steps_load_cruise_set_speed_value_2 | f32 | 6.8 | same | [613C] = **it** or 6.8 | `0x01A946` cruise_speed_steps_load |
| `0x0C2380` | cruise_speed_steps_load_cruise_step_up_kmh_value | f32 | 1.6 | same | [6140] = **it** | `0x01A946` cruise_speed_steps_load |
| `0x0C2384` | cruise_speed_steps_load_cruise_step_down_kmh_value | f32 | 1.6 | same | [6144] = **it** | `0x01A946` cruise_speed_steps_load |
| `0x0C2388` | hold_resume_request_cruise_speed_limit | f32 | 32 | same | **it** > [5FFC] | `0x01AA7E` hold_resume_request_update |
| `0x0C238C` | cruise_hold_buttons_cruise_setpoint_A_rec_limit | f32 | 2.5 | same | **it** > ([20CC] - [5FFC])<br>**it** > -([20CC] - [5FFC]) | `0x01AB1A` cruise_hold_buttons |
| `0x0C2390` | cruise_set_speeds_cruise_target_B_rec_ceiling | f32 | 230 | same | [20C4] = limit(?, 0 to **it**) | `0x01AF24` cruise_set_speeds_update |
| `0x0C2394` | cruise_set_speeds_cruise_speed_margin_1 | f32 | 0.241 | same | a cell = (limit((limit((limit([5FFC], [6134] to [6138]) - [6144]), [6134] to [6138]) + [6140]), [6134] to [6138]) - **it**) or ? | `0x01AF24` cruise_set_speeds_update |
| `0x0C2398` | cruise_set_speeds_cruise_target_B_rec_margin | f32 | 40 | same | a cell = ([20C4] - **it**) | `0x01AF24` cruise_set_speeds_update |
| `0x0C239C` | cruise_set_speeds_cruise_speed_margin_2 | f32 | 15 | same | a cell = ([5FFC] - **it**) | `0x01AF24` cruise_set_speeds_update |
| `0x0C23A0` | cruise_set_speeds_cruise_speed_margin_3 | f32 | 0.241 | same | a cell = (limit([5FFC], [6134] to [6138]) - **it**) or ? | `0x01AF24` cruise_set_speeds_update |
| `0x0C23A4` | cruise_setpoint_records_reseed_cruise_target_B_rec_ceiling | f32 | 100 | same | [20C4] = min([5FFC], **it**) or 0<br>[20CC] = min([5FFC], **it**) or 0 | `0x01B640` cruise_setpoint_records_reseed |
| `0x0C23A8` | cruise_target_speed_follow_value | f32 | 0 | same | [61B0] = **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C23AC` | cruise_target_speed_follow_cruise_target_B_rec_limit_1 | f32 | 0.001 | same | **it** > ([20C4] - [61B0]) | `0x01B828` cruise_target_speed_follow |
| `0x0C23B0` | cruise_target_speed_follow_limit_high | f32 | 2 | same | **it** > ([61B0] - [20C4]) | `0x01B828` cruise_target_speed_follow |
| `0x0C23B4` | cruise_target_speed_follow_cruise_target_B_rec_limit_2 | f32 | 2 | same | **it** > \|[20C4] - [5FFC]\| | `0x01B828` cruise_target_speed_follow |
| `0x0C23B8` | cruise_target_speed_follow_cruise_target_B_rec_limit_3 | f32 | 6 | same | ([20C4] - [5FFC]) > **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C23BC` | cruise_target_speed_follow_cruise_speed_margin | f32 | 2 | same | [5FFC] > ([61B0] + **it**) | `0x01B828` cruise_target_speed_follow |
| `0x0C23C0` | cruise_target_speed_follow_margin | f32 | 3 | same | ([61B0] - **it**) > [5FFC] | `0x01B828` cruise_target_speed_follow |
| `0x0C23C4` | cruise_target_speed_follow_argument_1 | f32 | 0.2 | same | argument f6 of 0x01B9FC: **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C23C8` | cruise_target_speed_follow_argument_2 | f32 | 3 | same | argument f6 of 0x01BA18: **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C23CC` | cruise_target_speed_follow_argument_3 | f32 | 6 | same | argument f6 of 0x01B9FC: **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C23D0` | cruise_target_speed_follow_argument_4 | f32 | 0.256 | same | argument f6 of 0x01B9FC: **it** | `0x01B828` cruise_target_speed_follow |
| `0x0C302C` | rear_o2_active_test_rear_o2_high_count_limit | u8 | 32 | same | [63AD] >= **it** | `0x01FD58` rear_o2_active_test |
| `0x0C302D` | airflow_8call_delta_airflow_change_call_divider_limit | u8 | 8 | same | [6438] >= **it** | `0x020426` airflow_8call_delta |
| `0x0C302E` | airflow_cap_load_and_lift_latch_pressure_low_count_limit | u8 | 125 | same | [6419] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C302F` | airflow_cap_load_and_lift_latch_limit | u8 | 0 | same | **it** = 90 | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3030` | airflow_cap_load_and_lift_latch_throttle_lift_latch_passes_limit_1 | u8 | 13 | same | [6418] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3031` | airflow_cap_load_and_lift_latch_throttle_lift_latch_passes_limit_2 | u8 | 13 | same | [6418] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3032` | rpm_filter_choice_gear_estimate_limit_low | u8 | 2 | same | [6810] >= **it** | `0x02362C` rpm_filter_choice |
| `0x0C3033` | rpm_filter_choice_gear_estimate_limit_high | u8 | 5 | same | [6810] > **it** | `0x02362C` rpm_filter_choice |
| `0x0C3034` | sai_pressure_rise_learn_limit | u8 | 0 | same | **it** = 90 | `0x02538C` sai_pressure_rise_learn |
| `0x0C3035` | sai_cut_recent_flag_limit | u8 | 1 | same | **it** = 1 | `0x0252D4` sai_cut_recent_flag |
| `0x0C3036` | equipment_bits_set_limit | u8 | 90 | same | **it** = 90<br>**it** = -91<br>**it** = -86 | `0x026104` equipment_bits_set |
| `0x0C3037` | equipment_bits_unpack_equipment_bits_1_value | u8 | 3 | same | [61E4] = **it** | `0x01CB68` equipment_bits_unpack |
| `0x0C3038` | equipment_bits_unpack_equipment_code_value | u8 | 2 | same | [61E5] = **it** | `0x01CB68` equipment_bits_unpack |
| `0x0C3039` | equipment_bits_unpack_equipment_bits_3_value | u8 | 2 | same | [61E6] = **it** | `0x01CB68` equipment_bits_unpack |
| `0x0C303A` | option_byte_61F4_rom | u8 | 0 | same | [61F4] = **it** | `0x01CF0C` option_byte_load |
| `0x0C303B` | throttle_steady_on_stop_limit | u8 | 4 | same | **it** > 5 | `0x01EFAA` sample_history_and_means |
| `0x0C303C` | cam_valve_current_measure_cam_valve_zero_passes_limit | u8 | 10 | same | [6454] > **it**<br>[6454] >= **it** | `0x0207FA` cam_valve_current_measure |
| `0x0C303D` | pedal_sensor_smoothing_pedal_not_let_go_fast_passes_limit | u8 | 4 | same | [64F2] >= **it** | `0x021338` pedal_sensor_smoothing |
| `0x0C303E` | switch_block_run_passes_limit | u8 | 250 | same | [67EC] > **it** | `0x022760` switch_block_update |
| `0x0C303F` | switch_block_limit_1 | u8 | 85 | same | **it** = -86 | `0x022760` switch_block_update |
| `0x0C3040` | switch_block_limit_2 | u8 | 7 | same | **it** = -1<br>[65E1] >= **it** | `0x022760` switch_block_update |
| `0x0C3041` | switch_block_limit_3 | u8 | 90 | same | **it** = 90 | `0x022760` switch_block_update |
| `0x0C3042` | switch_block_limit_4 | u8 | 90 | same | **it** = 90 | `0x022760` switch_block_update |
| `0x0C3043` | atm_estimate_coasting_gear_estimate_limit_low | u8 | 2 | same | [6810] >= **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C3044` | atm_estimate_coasting_gear_estimate_limit_high | u8 | 5 | same | [6810] > **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C3045` | atm_estimate_coasting_limit | u8 | 90 | same | **it** = 90 | `0x0250FC` atm_estimate_coasting |
| `0x0C3046` | unused_request_clear_unused_crank_step_counter_limit | u8 | 255 | same | [69D0] >= **it** | `0x026470` unused_request_clear |
| `0x0C3048` | throttle_position_counts_factor_low | u16 | 4096 | same | (**it** * (? - 0)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C304A` | throttle_position_counts_factor_high | u16 | 5120 | same | (**it** * (? - 819)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C304C` | fuel_level_average_run_passes_limit | u16 | 625 | same | [67EC] >= **it** | `0x01FAFC` fuel_level_average |
| `0x0C304E` | fuel_level_average_fuel_level_sample_passes_limit | u16 | 12 | same | [6394] >= **it** | `0x01FAFC` fuel_level_average |
| `0x0C3050` | fuel_level_average_fuel_level_samples_limit | u16 | 64 | same | [6396] >= **it** | `0x01FAFC` fuel_level_average |
| `0x0C3052` | airflow_cap_load_and_lift_latch_run_passes_limit | u16 | 0 | same | [67EC] >= **it** | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3054` | front_o2_hot_flags_run_passes_limit | u16 | 0 | same | [67EC] > **it** | `0x021B64` front_o2_hot_flags |
| `0x0C3056` | air_pump_pressure_rise_air_pump_off_passes_limit | u16 | 91 | same | [2F80] >= **it** | `0x021FE0` air_pump_pressure_rise |
| `0x0C3058` | sai_pressure_offsets_argument | u16 | 1 | same | argument r6 of 0x0BEA6C: **it** | `0x022292` sai_pressure_slow_kept |
| `0x0C305A` | start_hold_init_crank_signal_hold_keyon_value | u16 | 25 | same | [2220] = **it** or ([2220] - 0) or 0<br>returns **it** or ([2220] - 0) or 0 | `0x0231C2` start_hold_init |
| `0x0C305C` | start_hold_init_crank_signal_hold_keyon_limit | u16 | 0 | same | [2220] > **it**<br>[2220] = 25 or ([2220] - **it**) or 0<br>returns 25 or ([2220] - **it**) or 0 | `0x0231C2` start_hold_init |
| `0x0C305E` | start_stumble_detect_run_passes_limit | u16 | 63 | same | **it** > [67EC] | `0x023BA4` start_stumble_detect |
| `0x0C3060` | start_stumble_allowed_run_passes_limit | u16 | 1250 | same | [67EC] > **it**<br>[67EC] >= **it** | `0x023B18` start_stumble_allowed<br>`0x023BA4` start_stumble_detect |
| `0x0C3062` | start_rpm_sum_detect_off_run_passes_limit | u16 | 0 | same | [67EC] >= **it** | `0x023D60` start_rpm_sum_detect_off |
| `0x0C3064` | coldest_temp_since_start_run_passes_limit | u16 | 250 | same | [67EC] >= **it** | `0x024150` coldest_temp_since_start |
| `0x0C3066` | coldest_temp_keep_passes_over_50_kmh_cold_limit | u16 | 938 | same | [6834] >= **it** | `0x02423E` coldest_temp_keep |
| `0x0C3068` | sai_pressure_rise_learn_air_pump_test_wait_first_limit | u16 | 62 | same | [6900] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C306A` | sai_pump_time_used_margin_high | u16 | 62 | same | [6902] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C306C` | sai_pressure_rise_learn_air_pump_test_wait_limit | u16 | 15 | same | [6904] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C306E` | sai_pump_time_used_margin_low | u16 | 15 | same | [68E8] > **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C3070` | sai_pressure_rise_learn_air_pump_time_1_limit | u16 | 0 | same | [365C] >= **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C3072` | sai_cut_recent_flag_air_pump_after_cut_passes_value | u16 | 32 | same | [6906] = **it** | `0x0252D4` sai_cut_recent_flag |
| `0x0C3074` | outside_air_driving_gate_heat_soak_count_limit | u16 | 1024 | same | ([691C] + 1) >= **it**<br>[691C] = **it** | `0x0258DE` outside_air_driving_gate<br>`0x025848` intake_heat_start_values |
| `0x0C3076` | outside_air_driving_gate_run_passes_limit | u16 | 7500 | same | [67EC] > **it** | `0x0258DE` outside_air_driving_gate |
| `0x0C3078` | tipin_closed_throttle_gate_throttle_closed_override_limit | u16 | 3 | same | [6250] >= **it**<br>[6250] = **it** | `0x01DAAE` tipin_closed_throttle_gate<br>`0x01DA98` throttle_closed_override_start |
| `0x0C307A` | throttle_position_counts_margin_low | u16 | 0 | same | (4096 * (? - **it**)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C307C` | throttle_position_counts_margin_high | u16 | 819 | same | (5120 * (? - **it**)) >= 0 | `0x01D742` throttle_position_counts |
| `0x0C307E` | throttle_reading_ranges_throttle_counts_main_limit_1 | u16 | 538 | same | [6242] >= **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3080` | throttle_reading_ranges_throttle_counts_main_limit_2 | u16 | 542 | same | [6242] >= **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3082` | throttle_reading_ranges_throttle_counts_main_limit_3 | u16 | 900 | same | [6242] > **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3084` | throttle_reading_ranges_throttle_counts_main_limit_4 | u16 | 904 | same | [6242] > **it** | `0x01D9F0` throttle_reading_ranges |
| `0x0C3086` | throttle_sensor_match_step_down | u16 | 27 | same | argument r6 of 0x0BDD5A: (32768 - **it**)<br>(32768 - **it**)<br>(**it** + 32768) | `0x01D85A` throttle_sensor_match |
| `0x0C3088` | throttle_sensor_match_argument | u16 | 16384 | same | argument r6 of 0x0BDD1C: **it** | `0x01D85A` throttle_sensor_match |
| `0x0C308A` | throttle_fine_top_throttle_counts_main_margin | u16 | 98 | same | [6242] >= (table 0AAF3C - **it**) | `0x01DA36` throttle_fine_top |
| `0x0C308C` | keyon_sample_pass_argument | u16 | 3 | same | argument r5 of 0x01EF78: **it** | `0x01ED6C` keyon_sample_pass |
| `0x0C308E` | keyon_sample_store_passes_with_on_limit | u16 | 8 | same | [8C98] >= **it** | `0x01F148` keyon_sample_store |
| `0x0C3090` | keyoff_rest_pass_step_up | u16 | 3 | same | argument r5 of 0x01EF78: (446 + **it**)<br>(446 + **it**) | `0x01EDD4` keyoff_rest_pass |
| `0x0C3092` | keyoff_rest_store_keyoff_passes_after_stop_margin | u16 | 8 | same | [627A] >= (446 + **it**) | `0x01F20E` keyoff_rest_store |
| `0x0C3094` | keyon_first_passes_keyon_measure_passes_limit | u16 | 4 | same | [62CC] > **it** | `0x01EECC` keyon_first_passes |
| `0x0C3096` | throttle_stop_average_throttle_on_stop_passes_limit | u16 | 10 | same | [6278] >= **it** | `0x01E27A` throttle_stop_average |
| `0x0C3098` | throttle_zero_stuck_trim_throttle_pushed_shut_passes_limit | u16 | 12 | same | [6288] >= **it** | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C309A` | throttle_upper_stop_learn_throttle_push_open_no_move_limit | u16 | 12 | same | [628A] >= **it** | `0x01EACA` throttle_upper_stop_learn |
| `0x0C309C` | throttle_zero_idle_trim_idle_air_at_upper_limit | u16 | 375 | same | [6268] >= **it**<br>[626A] >= **it** | `0x01DF06` throttle_zero_idle_trim |
| `0x0C309E` | throttle_zero_idle_trim_passes_since_throttle_zero_limit | u16 | 375 | same | [626C] >= **it** | `0x01DF06` throttle_zero_idle_trim |
| `0x0C30A0` | plate_heat_correction_plate_heat_correction_wait_limit | u16 | 375 | same | [6224] >= **it**<br>[6226] >= **it** | `0x01D540` plate_heat_correction |
| `0x0C30A2` | tumble_valve_positions_tgv_shut_passes_limit_high | u16 | 172 | same | [6470] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30A4` | tumble_valve_positions_tgv_shut_passes_limit_low | u16 | 11 | same | [6470] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30A6` | tumble_valve_positions_tumble_valve_1_shut_passes_limit | u16 | 5 | same | [6472] >= **it**<br>[6474] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30A8` | tumble_valve_positions_tgv_not_shut_passes_limit | u16 | 88 | same | [6476] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30AA` | tumble_valve_positions_tumble_valves_open_passes_limit | u16 | 60 | same | [6478] >= **it**<br>[647A] >= **it** | `0x0209DC` tumble_valve_positions |
| `0x0C30AC` | pedal_zero_learn_run_passes_limit | u16 | 125 | same | [67EC] >= **it** | `0x021416` pedal_zero_learn |
| `0x0C30AE` | pedal_zero_learn_pedal_steady_passes_limit | u16 | 13 | same | [6534] >= **it** | `0x021416` pedal_zero_learn |
| `0x0C30B0` | pedal_released_pedal_released_pass_count_limit | u16 | 3 | same | [64F0] >= **it**<br>[64F0] = **it** | `0x0218F6` pedal_released_flags<br>`0x02121C` pedal_block_start |
| `0x0C30B2` | sai_pressure_offsets_air_pump_off_passes_limit | u16 | 313 | same | [2F80] >= **it** | `0x022292` sai_pressure_slow_kept |
| `0x0C30B4` | supply_volts_mean_argument | u16 | 32768 | same | argument r6 of 0x0BDD1C: **it** | `0x022636` supply_volts_mean |
| `0x0C30B6` | switch_block_switch_block_passes_limit | u16 | 250 | same | [65DC] > **it** | `0x022760` switch_block_update |
| `0x0C30B8` | wiper_hold_wiper_hold_passes_left_value | u16 | 2500 | same | [65DE] = **it**<br>returns **it** | `0x022C84` wiper_hold |
| `0x0C30BA` | switch_block_ac_pressure_pin_steady_limit_1 | u16 | 750 | same | [65E2] >= **it** | `0x022760` switch_block_update |
| `0x0C30BC` | switch_block_ac_pressure_pin_steady_limit_2 | u16 | 750 | same | [65E2] >= **it** | `0x022760` switch_block_update |
| `0x0C30BE` | gear_steady_gear_estimate_same_passes_limit | u16 | 31 | same | [6828] >= **it** | `0x024024` gear_steady_update |
| `0x0C30C4` | outside_pressure_stopped_engine_stopped_passes_limit | u16 | 625 | same | [68BC] >= **it** | `0x024E7C` outside_pressure_stopped |
| `0x0C30C6` | atm_estimate_wide_open_wide_open_passes_limit | u16 | 63 | same | [68C2] >= **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C30C8` | outside_pressure_flag_overrun_cut_passes_limit | u16 | 625 | same | [68BE] >= **it** | `0x0250AA` outside_pressure_flag |
| `0x0C30CA` | atm_estimate_coasting_downhill_passes_limit | u16 | 188 | same | [68C0] >= **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C30CC` | unused_request_hold_unused_hold_time_value | u16 | 250 | same | [69E0] = **it**<br>returns **it** or ([69E0] + -1) or [69E0] | `0x0264A0` unused_request_hold |
| `0x0C30D0` | manifold_pressure_average_manifold_pressure_mean_step_up | f32 | 0.130244 | same | [61FC] = (([63F8] + **it**) / 0.001653)<br>returns 0x003190() or (([63F8] + **it**) / 0.001653) | `0x01CF80` manifold_pressure_average |
| `0x0C30D4` | manifold_pressure_average_manifold_pressure_mean_divisor | f32 | 0.001653 | same | [61FC] = (([63F8] + 0.130244) / **it**)<br>returns 0x003190() or (([63F8] + 0.130244) / **it**) | `0x01CF80` manifold_pressure_average |
| `0x0C30D8` | manifold_pressure_average_manifold_mean_change_limit_1 | f32 | -15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30DC` | manifold_pressure_average_manifold_mean_change_limit_2 | f32 | 15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30E0` | manifold_pressure_average_manifold_mean_change_limit_3 | f32 | -15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30E4` | manifold_pressure_average_manifold_mean_change_limit_4 | f32 | 15 | same | **it** > [6200] | `0x01CF80` manifold_pressure_average |
| `0x0C30E8` | manifold_pressure_average_rpm_limit_low | f32 | 10000 | same | [6624] > **it** | `0x01CF80` manifold_pressure_average |
| `0x0C30EC` | manifold_pressure_average_rpm_limit_high | f32 | 11000 | same | [6624] > **it** | `0x01CF80` manifold_pressure_average |
| `0x0C30F0` | intake_air_cells_adc_30_volts_smoothed_smoothing | f32 | 0.0625 | same | [636C] = smooth([6370], [636C], **it**)<br>returns smooth([6370], [636C], **it**) | `0x01F97C` intake_air_cells |
| `0x0C30F4` | fuel_level_average_fuel_level_slow_smoothing | f32 | 0.125 | same | [6380] = smooth([637C], [6380], **it**) | `0x01FAFC` fuel_level_average |
| `0x0C30F8` | rear_o2_high_count_rear_o2_volts_limit | f32 | 0.45 | same | **it** > [43FC] | `0x01FD3A` rear_o2_high_count_step |
| `0x0C30FC` | rear_o2_active_latch_rear_o2_volts_smoothing | f32 | 0.25 | same | [63A0] = smooth([43FC], [63A0], **it**)<br>returns smooth([43FC], [63A0], **it**) | `0x01FC90` rear_o2_active_latch |
| `0x0C3104` | airflow_cap_load_and_lift_latch_factor_high | f32 | 1 | same | [63C4] = min((([69F4] * **it**) + [63C0] * [63F0]), 475) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3108` | airflow_lags_airflow_half_lag_32ms_smoothing | f32 | 0.5 | same | [63CC] = smooth([63C4], [63CC], **it**) | `0x020468` airflow_lags |
| `0x0C310C` | airflow_cap_load_and_lift_latch_load_from_maf_limited_smoothing | f32 | 1 | same | [63E4] = min(smooth([63DC], [63E4], **it**), [63EC]) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3110` | airflow_cap_load_and_lift_latch_load_from_pressure_at_start_factor | f32 | 0.0017 | same | [640C] = (([620C] * **it**) - 0.1013) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3114` | airflow_cap_load_and_lift_latch_load_from_pressure_at_start_step_down | f32 | 0.1013 | same | [640C] = (([620C] * 0.0017) - **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3118` | airflow_cap_load_and_lift_latch_start_load_over_maf_load_ceiling | f32 | 2.3 | same | [6410] = limit(([640C] / [6408]), 1 to **it**)<br>[6414] = limit(([6414] - 0.1), 1 to **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C311C` | airflow_cap_load_and_lift_latch_start_load_factor_step_down | f32 | 0.1 | same | [6414] = limit(([6414] - **it**), 1 to 2.3) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3120` | airflow_cap_load_and_lift_latch_smoothing_1 | f32 | 1 | same | [63F8] = smooth([63DC], [63F8], **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3124` | airflow_cap_load_and_lift_latch_load_before_last_smoothing | f32 | 0.09 | same | smooth([63E8], [63F8], 0.09 or **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3128` | airflow_cap_load_and_lift_latch_smoothing_2 | f32 | 0.09 | same | [63F8] = smooth([63E8], [63F8], **it**) or ? | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C312C` | airflow_cap_load_and_lift_latch_factor_low | f32 | 0.001751 | same | [63F8] = max((([620C] * **it**) - 0.0834), 0) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3130` | airflow_cap_load_and_lift_latch_step_down | f32 | 0.0834 | same | [63F8] = max((([620C] * 0.001751) - **it**), 0) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3134` | airflow_cap_load_and_lift_latch_load_limit_for_hot_fuel_smoothing | f32 | 0.125 | same | [6400] = smooth([63F8], [6400], **it**)<br>returns smooth([63F8], [6400], **it**) | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3138` | airflow_cap_load_and_lift_latch_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C313C` | airflow_cap_load_and_lift_latch_rpm_limit_high | f32 | 4400 | same | **it** > [6624] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3140` | airflow_cap_load_and_lift_latch_throttle_plate_angle_limit_high | f32 | 30 | same | **it** > [62DC] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3144` | airflow_cap_load_and_lift_latch_speed_limit | f32 | 50 | same | **it** > [65FC] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3148` | airflow_cap_load_and_lift_latch_plate_change_2calls_limit_low | f32 | -4 | same | **it** > [62E4] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C314C` | airflow_cap_load_and_lift_latch_plate_change_2calls_limit_high | f32 | 0 | same | **it** > [62E4] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3150` | airflow_cap_load_and_lift_latch_rpm_limit_low | f32 | 3000 | same | **it** > [6624] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3154` | airflow_cap_load_and_lift_latch_throttle_plate_angle_limit_low | f32 | 1.5 | same | **it** > [62DC] | `0x01FE46` airflow_cap_load_and_lift_latch |
| `0x0C3158` | pressure_low_pass_count_manifold_pressure_minus_limit | f32 | 5000 | same | **it** > [6210] | `0x0205A4` pressure_low_pass_count |
| `0x0C315C` | airflow_lags_airflow_plain_copy_smoothing | f32 | 1 | same | [63D8] = smooth([63C4], [63D8], **it**)<br>returns smooth([63C4], [63D8], **it**) | `0x020468` airflow_lags |
| `0x0C3160` | tumble_valve_positions_tumble_valve_1_open_pct_limit_low | f32 | 20 | same | **it** > [6458]<br>**it** > [645C] | `0x0209DC` tumble_valve_positions |
| `0x0C3164` | tumble_valve_positions_tumble_valve_1_open_pct_limit_high | f32 | 80 | same | **it** > [6458]<br>**it** > [645C] | `0x0209DC` tumble_valve_positions |
| `0x0C3184` | front_lambda_filters_front_o2_lambda_lag_value | f32 | 0.5 | same | [6540] = smooth(limit((1 + (-1 + [8DE4]) * table 0AAE8C), 0.75 to (1 + 1)), [6540], **it**) | `0x021A3C` front_lambda_filters |
| `0x0C3188` | front_lambda_filters_front_lambda_smooth_a_value | f32 | 0.25 | same | [6544] = smooth(limit((1 + (-1 + [8DE4]) * table 0AAE8C), 0.75 to (1 + 1)), [6544], **it**) | `0x021A3C` front_lambda_filters |
| `0x0C318C` | front_lambda_filters_front_lambda_smooth_b_value | f32 | 0.25 | same | [6548] = smooth(limit((1 + (-1 + [8DE4]) * table 0AAE8C), 0.75 to (1 + 1)), [6548], **it**) | `0x021A3C` front_lambda_filters |
| `0x0C3190` | front_o2_hot_flags_front_o2_resistance_ohms_limit_1 | f32 | 35 | same | [40C8] > **it** | `0x021B64` front_o2_hot_flags |
| `0x0C3194` | front_o2_hot_flags_front_o2_resistance_ohms_limit_2 | f32 | 40 | same | [40C8] > **it** | `0x021B64` front_o2_hot_flags |
| `0x0C3198` | front_o2_hot_flags_front_o2_resistance_ohms_limit_3 | f32 | 50 | same | **it** > [40C8] | `0x021B64` front_o2_hot_flags |
| `0x0C319C` | front_o2_hot_flags_cl_lambda_target_out_limit_low | f32 | 0.99 | same | **it** > [77C8] | `0x021B64` front_o2_hot_flags |
| `0x0C31A0` | front_o2_hot_flags_cl_lambda_target_out_limit_high | f32 | 1.01 | same | **it** > [77C8] | `0x021B64` front_o2_hot_flags |
| `0x0C31A4` | front_o2_hot_flags_cl_lambda_target_out_margin | f32 | 0.0146 | same | ([77C8] - **it**) > [6540]<br>([77C8] + **it**) > [6540] | `0x021B64` front_o2_hot_flags |
| `0x0C31A8` | front_o2_hot_flags_front_o2_lambda_lag_limit | f32 | 255 | same | **it** > [6540] | `0x021B64` front_o2_hot_flags |
| `0x0C31AC` | front_o2_hot_flags_front_o2_resistance_ohms_limit_4 | f32 | 0 | same | **it** > [40C8] | `0x021B64` front_o2_hot_flags |
| `0x0C31B0` | front_lean_episode_front_o2_lambda_lag_limit_low | f32 | 1.1 | same | **it** > [6540] | `0x021C68` front_lean_episode_check |
| `0x0C31B4` | front_lean_episode_front_o2_lambda_lag_limit_high | f32 | 1.18 | same | **it** > [6540] | `0x021C68` front_lean_episode_check |
| `0x0C31B8` | sai_pressure_low_high_sai_pressure_slow_smoothing | f32 | 0.25 | same | [655C] = smooth([4108], [655C], **it**) | `0x021EF6` sai_pressure_low_high |
| `0x0C31BC` | air_pump_pressure_rise_rpm_limit_1 | f32 | 10000 | same | [6624] > **it** | `0x021FE0` air_pump_pressure_rise |
| `0x0C31C0` | air_pump_pressure_rise_rpm_limit_2 | f32 | 10000 | same | [6624] > **it** | `0x021FE0` air_pump_pressure_rise |
| `0x0C31C4` | air_pump_pressure_rise_pump_pressure_change_limit_1 | f32 | -10 | same | **it** or -10 > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31C8` | air_pump_pressure_rise_pump_pressure_change_limit_2 | f32 | 10 | same | **it** or 10 > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31CC` | air_pump_pressure_rise_pump_pressure_change_limit_3 | f32 | -10 | same | -10 or **it** > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31D0` | air_pump_pressure_rise_pump_pressure_change_limit_4 | f32 | 10 | same | 10 or **it** > [656C] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31D4` | air_pump_pressure_rise_air_pump_line_pressure_smoothing | f32 | 0.35 | same | [6570] = smooth([6568], [6568], **it**)<br>returns smooth([6568], [6568], **it**) or 0x003190() | `0x021FE0` air_pump_pressure_rise |
| `0x0C31D8` | air_pump_pressure_rise_outside_pressure_kept_mmhg_smoothing | f32 | 0.35 | same | [2200] = 760 or smooth([4108], [2200], **it**) or [2200]<br>[2208] = smooth([4108], [2208], **it**) or [2208]<br>[6568] = 760 or smooth([4108], [2200], **it**) or [2200] | `0x021FE0` air_pump_pressure_rise |
| `0x0C31DC` | sai_pressure_offsets_limit_low | f32 | 400 | same | 0x0BEA6C() >= word(**it**)<br>[6580] = 760 or limit([6580], **it** to 800) or ?<br>[2218] = word(760) or word(limit([6580], **it** to 800)) or ? | `0x022292` sai_pressure_slow_kept |
| `0x0C31E0` | sai_pressure_offsets_limit_high | f32 | 800 | same | 0x0BEA6C() > word(**it**)<br>[6580] = 760 or limit([6580], 400 to **it**) or ?<br>[2218] = word(760) or word(limit([6580], 400 to **it**)) or ? | `0x022292` sai_pressure_slow_kept |
| `0x0C31E4` | start_hold_release_plate_sensor_1_opening_limit | f32 | 0.8 | same | **it** > ([44B4] / [8CE0]) | `0x023120` start_hold_release |
| `0x0C31E8` | rpm_and_lags_rpm_lag_k03125_capped_step_up | f32 | 125 | same | [6628] = min(smooth([6624], [6628], 0.03125), ([6624] + **it**)) | `0x0232A6` rpm_and_lags_update |
| `0x0C31EC` | rpm_and_lags_rpm_lag_k03125_capped_smoothing | f32 | 0.03125 | same | [6628] = min(smooth([6624], [6628], **it**), ([6624] + 125)) | `0x0232A6` rpm_and_lags_update |
| `0x0C31F0` | rpm_and_lags_rpm_lag_k05_smoothing | f32 | 0.05 | same | [662C] = smooth([6624], [662C], **it**) | `0x0232A6` rpm_and_lags_update |
| `0x0C31F4` | rpm_and_lags_rpm_lag_slow_smoothing | f32 | 0.0313 | same | [6630] = smooth([6624], [6630], **it**) | `0x0232A6` rpm_and_lags_update |
| `0x0C31F8` | pedal_steadiness_lag_pedal_cell_lag_k018_smoothing | f32 | 0.018 | same | [6788] = smooth([64D8], [6788], **it**) | `0x0235F8` pedal_steadiness_lag |
| `0x0C31FC` | rpm_filter_choice_limit_1 | f32 | 1450 | same | **it** > [6624] | `0x02362C` rpm_filter_choice |
| `0x0C3200` | rpm_filter_choice_limit_2 | f32 | 1550 | same | **it** > [6624] | `0x02362C` rpm_filter_choice |
| `0x0C3204` | rpm_filter_choice_limit_3 | f32 | 4400 | same | **it** > [6624] | `0x02362C` rpm_filter_choice |
| `0x0C3208` | rpm_filter_choice_limit_4 | f32 | 4500 | same | **it** > [6624] | `0x02362C` rpm_filter_choice |
| `0x0C320C` | rpm_filter_choice_load_raw_by_rpm_limit_1 | f32 | 0.95 | same | **it** > [63E0] | `0x02362C` rpm_filter_choice |
| `0x0C3210` | rpm_filter_choice_load_raw_by_rpm_limit_2 | f32 | 1 | same | **it** > [63E0] | `0x02362C` rpm_filter_choice |
| `0x0C3214` | rpm_filter_choice_load_raw_by_rpm_limit_3 | f32 | 2.95 | same | **it** > [63E0] | `0x02362C` rpm_filter_choice |
| `0x0C3218` | rpm_filter_choice_load_raw_by_rpm_limit_4 | f32 | 3 | same | **it** > [63E0] | `0x02362C` rpm_filter_choice |
| `0x0C321C` | rpm_filter_choice_speed_limit | f32 | 20 | same | **it** > [65FC] | `0x02362C` rpm_filter_choice |
| `0x0C3220` | rpm_filter_choice_pedal_cell_abs_deviation_limit_low | f32 | 17.8 | same | **it** > [678C] | `0x02362C` rpm_filter_choice |
| `0x0C3224` | rpm_filter_choice_pedal_cell_abs_deviation_limit_high | f32 | 32.3 | same | **it** > [678C] | `0x02362C` rpm_filter_choice |
| `0x0C3228` | map_rpm_limit | f32 | 0.001 | same | **it** > ? | `0x023762` map_rpm_update |
| `0x0C322C` | map_rpm_map_rpm_offset_factor | f32 | 0.95 | same | [67A4] = ([679C] - [6624]) or ([67A4] * **it**) or 0 or ? | `0x023762` map_rpm_update |
| `0x0C3230` | map_rpm_smoothing | f32 | 0.3 | same | [679C] = smooth([6794], [679C], **it**) or ? | `0x023762` map_rpm_update |
| `0x0C3234` | start_stumble_detect_idle_speed_target_final_margin | f32 | 100 | same | ([895C] + **it**) > [6624] | `0x023BA4` start_stumble_detect |
| `0x0C3238` | start_stumble_detect_coolant_limit | f32 | 0 | same | **it** > [6350] | `0x023BA4` start_stumble_detect |
| `0x0C323C` | start_stumble_detect_speed_limit | f32 | 2 | same | **it** > [65FC] | `0x023BA4` start_stumble_detect |
| `0x0C3240` | start_stumble_detect_idle_target_at_start_margin | f32 | 50 | same | ([67F8] - **it**) > [6624] | `0x023BA4` start_stumble_detect |
| `0x0C3244` | start_stumble_detect_manifold_pressure_limit | f32 | 200 | same | **it** > [620C] | `0x023BA4` start_stumble_detect |
| `0x0C3248` | start_rpm_sum_detect_off_start_coolant_limit_low | f32 | 119 | same | **it** > [6354] | `0x023D60` start_rpm_sum_detect_off |
| `0x0C324C` | start_rpm_sum_detect_off_start_coolant_limit_high | f32 | 120 | same | **it** > [6354] | `0x023D60` start_rpm_sum_detect_off |
| `0x0C3250` | coldest_temp_since_start_coolant_limit_high | f32 | 40 | same | **it** > [6350] | `0x024150` coldest_temp_since_start |
| `0x0C3254` | coldest_temp_since_start_coolant_limit_low | f32 | 5 | same | \|[6350] - [6364]\| > **it** | `0x024150` coldest_temp_since_start |
| `0x0C3258` | coldest_temp_since_start_step_up | f32 | 2 | same | [682C] = min([682C], min(([2224] + **it**), min([6350], [6364]))) or ?<br>[6830] = min([6830], min(([222C] + **it**), min([6350], [6364]))) or ?<br>returns min([6830], min(([222C] + **it**), min([6350], [6364]))) or ? | `0x024150` coldest_temp_since_start |
| `0x0C325C` | coldest_temp_defaults_coldest_temp_kept_value | f32 | 40 | same | [2224] = **it**<br>[222C] = **it** | `0x0242DE` coldest_temp_defaults |
| `0x0C3260` | coldest_temp_defaults_coldest_temp_last_real_drive_value | f32 | 50 | same | [2234] = **it** | `0x0242DE` coldest_temp_defaults |
| `0x0C3264` | coldest_temp_keep_speed_limit | f32 | 50 | same | **it** > [65FC] | `0x02423E` coldest_temp_keep |
| `0x0C3268` | sai_flow_model_air_pump_volume_flow_smoothing | f32 | 0.5 | same | [68D4] = smooth([68E0], [68D4], **it**) | `0x025660` sai_flow_model |
| `0x0C326C` | sai_flow_model_air_pump_rise_ratio_divisor | f32 | 188.16 | same | [68DC] = ([224C] / **it**) | `0x025660` sai_flow_model |
| `0x0C3270` | sai_pressure_rise_learn_air_pump_pressure_rise_floor | f32 | 0 | same | [224C] = limit(([68CC] / ([68EA] * 1 + 0)), **it** to 240) | `0x02538C` sai_pressure_rise_learn |
| `0x0C3274` | sai_pressure_rise_learn_air_pump_pressure_rise_ceiling | f32 | 240 | same | [224C] = limit(([68CC] / ([68EA] * 1 + 0)), 0 to **it**) | `0x02538C` sai_pressure_rise_learn |
| `0x0C3278` | sai_pressure_rise_learn_air_pump_pressure_rise_value | f32 | 0 | same | [224C] = **it** | `0x02538C` sai_pressure_rise_learn |
| `0x0C327C` | sai_cut_recent_flag_rpm_limit_high | f32 | 11000 | same | **it** > [6624] | `0x0252D4` sai_cut_recent_flag |
| `0x0C3280` | sai_cut_recent_flag_rpm_limit_low | f32 | 10000 | same | **it** > [6624] | `0x0252D4` sai_cut_recent_flag |
| `0x0C3284` | sai_cut_recent_flag_airflow_limit_high | f32 | 1 | same | **it** > [63C4] | `0x0252D4` sai_cut_recent_flag |
| `0x0C3288` | sai_cut_recent_flag_airflow_limit_low | f32 | 0 | same | **it** > [63C4] | `0x0252D4` sai_cut_recent_flag |
| `0x0C328C` | sai_learned_rise_air_pump_pressure_rise_limit | f32 | 140 | same | [224C] > **it** | `0x025818` sai_learned_rise_check |
| `0x0C3290` | outside_air_driving_gate_speed_limit | f32 | 10 | same | **it** > [65FC] | `0x0258DE` outside_air_driving_gate |
| `0x0C3294` | intake_heat_at_start_coolant_limit | f32 | -30 | same | ([6354] - [2184]) > **it** | `0x025978` intake_heat_at_start |
| `0x0C3298` | intake_heat_at_start_intake_air_temp_limit | f32 | -10 | same | ([6364] - [2268]) > **it** | `0x025978` intake_heat_at_start |
| `0x0C329C` | intake_heat_soak_intake_air_smoothed_soak_smoothing | f32 | 0.05 | same | [690C] = smooth([6364], [690C], **it**) | `0x0259E0` intake_heat_soak |
| `0x0C32A0` | intake_heat_soak_coolant_limit | f32 | 85 | same | [6350] > **it** | `0x0259E0` intake_heat_soak |
| `0x0C32A4` | intake_heat_soak_speed_limit | f32 | 10 | same | **it** > [65FC] | `0x0259E0` intake_heat_soak |
| `0x0C32A8` | intake_heat_soak_intake_temp_smooth_change_limit_1 | f32 | 0 | same | [6910] > **it** | `0x0259E0` intake_heat_soak |
| `0x0C32AC` | intake_heat_soak_intake_temp_smooth_change_limit_2 | f32 | 0 | same | **it** > [6910] | `0x0259E0` intake_heat_soak |
| `0x0C32B0` | intake_heat_soak_intake_heat_soak_cell_step_up_1 | f32 | 1 | same | [2260] = max(min(min(([2260] + **it** * [6910]), [6918]), 20), 0) or ? | `0x0259E0` intake_heat_soak |
| `0x0C32B4` | intake_heat_soak_intake_heat_soak_cell_step_up_2 | f32 | 1 | same | ([2260] + **it** * [6910])<br>min(([2260] + 1 * [6910]) or ([2260] + **it** * [6910]), [6918]) | `0x0259E0` intake_heat_soak |
| `0x0C32B8` | intake_heat_soak_intake_heat_limit_factor | f32 | 1 | same | [6918] = (([6364] - [682C]) * **it**) | `0x0259E0` intake_heat_soak |
| `0x0C32BC` | intake_heat_soak_intake_heat_soak_cell_floor | f32 | 20 | same | [2260] = max(min(min(([2260] + 1 * [6910]), [6918]), **it**), 0) or ? | `0x0259E0` intake_heat_soak |
| `0x0C32C8` | intake_heat_kept_defaults_outside_air_estimate_cell_value | f32 | 50 | same | [2270] = **it** | `0x025866` intake_heat_kept_defaults |
| `0x0C32CC` | throttle_sensor_lag_throttle_sensor_1_smoothed_smoothing | f32 | 0.25 | same | [6308] = smooth([44B4], [6308], **it**)<br>returns smooth([44B4], [6308], **it**) | `0x01F3D8` throttle_sensor_lag |
| `0x0C32D0` | plate_with_fault_substitute_throttle_plate_angle_value | f32 | 7 | same | [62DC] = [62D4] or **it** | `0x01F4AE` plate_with_fault_substitute |
| `0x0C32D4` | tipin_closed_throttle_gate_throttle_plate_angle_margin_high | f32 | 0.97 | same | [62DC] > ([8798] + **it**)<br>[62DC] > (([8798] + **it**) + 0.1221)<br>([8798] + **it**) > [62DC] | `0x01DAAE` tipin_closed_throttle_gate |
| `0x0C32D8` | tipin_closed_throttle_gate_throttle_plate_angle_margin_low | f32 | 0.1221 | same | [62DC] > (([8798] + 0.97) + **it**)<br>(([8798] + 0.97) + **it**) > [62DC] | `0x01DAAE` tipin_closed_throttle_gate |
| `0x0C32DC` | plate_percent_and_opening_above_idle_air_plate_margin_high | f32 | 0.2442 | same | ([8798] + **it**) > [62DC]<br>(([8798] + **it**) + 0.1221) > [62DC] | `0x01F4E0` plate_percent_and_opening_above_idle_plate |
| `0x0C32E0` | plate_percent_and_opening_above_idle_air_plate_margin_low | f32 | 0.1221 | same | (([8798] + 0.2442) + **it**) > [62DC] | `0x01F4E0` plate_percent_and_opening_above_idle_plate |
| `0x0C32E4` | plate_opened_since_start_throttle_plate_measured_P13_limit | f32 | 70 | same | **it** > [62D4] | `0x01F6C0` plate_opened_since_start |
| `0x0C32E8` | plate_lag_throttle_sensor_2_smoothed_smoothing | f32 | 0.25 | same | [630C] = smooth([44B8], [630C], **it**)<br>returns smooth([44B8], [630C], **it**) | `0x01F3F6` plate_lag_step |
| `0x0C32EC` | throttle_lag_plate_1_smoothed_smoothing | f32 | 0.5 | same | [6300] = smooth([6228], [6300], **it**) | `0x01F416` throttle_lag_step |
| `0x0C32F0` | throttle_lag_plate_2_smoothed_smoothing | f32 | 0.5 | same | [6304] = smooth([622C], [6304], **it**)<br>returns smooth([622C], [6304], **it**) or 0x029AC0() | `0x01F416` throttle_lag_step |
| `0x0C32F4` | sample_history_and_means_plate_1_sample_newest_limit_low | f32 | 16.534 | same | **it** > [62B0]<br>**it** > [6228] | `0x01EFAA` sample_history_and_means<br>`0x01F08A` keyoff_rest_mean |
| `0x0C32F8` | sample_history_and_means_plate_1_sample_newest_limit_high | f32 | 27.466 | same | [62B0] > **it**<br>[6228] > **it** | `0x01EFAA` sample_history_and_means<br>`0x01F08A` keyoff_rest_mean |
| `0x0C32FC` | throttle_steady_on_stop_plate_position_now_stop_limit_low | f32 | 0.2441 | same | **it** > \|[62B0] - ?\| | `0x01EFAA` sample_history_and_means |
| `0x0C3300` | keyon_sample_store_throttle_spring_rest_floor | f32 | 16.534 | same | [2150] = limit([6298], **it** to 27.466)<br>[2160] = limit(..., 10.88 to 33.12)<br>[2158] = limit([62A0], **it** to 27.466) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3304` | keyon_sample_store_throttle_spring_rest_ceiling | f32 | 27.466 | same | [2150] = limit([6298], 16.534 to **it**)<br>[2160] = limit(..., 10.88 to 33.12)<br>[2158] = limit([62A0], 16.534 to **it**) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3308` | keyon_sample_store_keyon_sample_rec_b_floor | f32 | 10.88 | same | [2160] = limit(..., **it** to 33.12)<br>[2168] = limit(..., **it** to 33.12) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C330C` | keyon_sample_store_keyon_sample_rec_b_ceiling | f32 | 33.12 | same | [2160] = limit(..., 10.88 to **it**)<br>[2168] = limit(..., 10.88 to **it**) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3310` | keyon_sample_store_keyon_sample_rec_b_value_1 | f32 | 125 | same | [2160] = limit(..., 10.88 to 33.12)<br>[2168] = limit(..., 10.88 to 33.12) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3314` | keyon_sample_store_keyon_sample_rec_b_value_2 | f32 | 125 | same | [2160] = limit(..., 10.88 to 33.12)<br>[2168] = limit(..., 10.88 to 33.12) | `0x01F148` keyon_sample_store<br>`0x01F20E` keyoff_rest_store |
| `0x0C3318` | keyon_sample_cells_reset_throttle_spring_rest_value | f32 | 22 | same | [2150] = **it**<br>[2158] = **it** | `0x01EC2A` keyon_sample_cells_reset<br>`0x01EC58` keyoff_sample_cells_reset |
| `0x0C331C` | keyon_sample_cells_reset_keyon_sample_rec_b_value | f32 | 22 | same | [2160] = **it**<br>[2168] = **it** | `0x01EC2A` keyon_sample_cells_reset<br>`0x01EC58` keyoff_sample_cells_reset |
| `0x0C3320` | throttle_stop_average_plate_stop_mean_smoothing | f32 | 0.5 | same | [6270] = smooth([6228], [6270], **it**)<br>[6274] = smooth([622C], [6274], **it**) | `0x01E27A` throttle_stop_average |
| `0x0C3324` | throttle_stop_learn_store_plate_stop_mean_limit_1 | f32 | 0 | same | **it** > ([6270] - ?)<br>**it** > -([6270] - ?)<br>**it** > ([6274] - ?) | `0x01E360` throttle_stop_learn_store |
| `0x0C3328` | throttle_stop_learn_store_plate_stop_mean_limit_2 | f32 | 0 | same | **it** > \|[6270] - ?\|<br>**it** > \|[6274] - ?\| | `0x01E360` throttle_stop_learn_store |
| `0x0C332C` | throttle_stop_learn_store_throttle_spring_rest_limit | f32 | 0.887 | same | **it** > \|[2150] - [6270]\| | `0x01E360` throttle_stop_learn_store |
| `0x0C3330` | throttle_stop_learn_store_plate_stop_mean_limit_3 | f32 | 20.645 | same | a cell = limit([6270], 9.355 to **it**)<br>a cell = limit((? + (([6270] - ?) / 4)), 9.355 to **it**) or ?<br>a cell = limit([6274], 9.355 to **it**) or ? | `0x01E360` throttle_stop_learn_store |
| `0x0C3334` | throttle_stop_learn_store_plate_stop_mean_limit_4 | f32 | 9.355 | same | a cell = limit([6270], **it** to 20.645)<br>a cell = limit((? + (([6270] - ?) / 4)), **it** to 20.645) or ?<br>a cell = limit([6274], **it** to 20.645) or ? | `0x01E360` throttle_stop_learn_store |
| `0x0C3338` | throttle_stop_learn_store_plate_stop_mean_limit_5 | f32 | 4 | same | a cell = limit((? + (([6270] - ?) / **it**)), 9.355 to 20.645) or ? | `0x01E360` throttle_stop_learn_store |
| `0x0C333C` | throttle_zero_offsets_defaults_throttle_sensor_offset_kept_value | f32 | 10.384 | same | [20F4] = **it**<br>[6264] = ?<br>[20FC] = **it** | `0x01DC28` throttle_zero_offsets_defaults |
| `0x0C3340` | throttle_at_stop_saturated_servo_duty_percent_limit | f32 | 95 | same | -**it** > [8D4C]<br>**it** > [8D4C] | `0x01E816` throttle_at_stop_saturated |
| `0x0C3344` | throttle_at_stop_saturated_plate_1_smoothed_limit | f32 | 0.1831 | same | **it** > \|[6300] - [628C]\|<br>**it** > \|[6304] - [6290]\| | `0x01E816` throttle_at_stop_saturated |
| `0x0C3348` | throttle_at_stop_saturated_final_plate_target_limit_low | f32 | 9.232 | same | **it** > [842C] | `0x01E816` throttle_at_stop_saturated |
| `0x0C334C` | throttle_at_stop_saturated_plate_sensor_1_opening_limit_low | f32 | 19.616 | same | **it** > [44B4] | `0x01E816` throttle_at_stop_saturated |
| `0x0C3350` | throttle_at_stop_saturated_final_plate_target_limit_high | f32 | 78.3075 | same | [842C] > **it** | `0x01E816` throttle_at_stop_saturated |
| `0x0C3354` | throttle_at_stop_saturated_plate_sensor_1_opening_limit_high | f32 | 97.9235 | same | [44B4] > **it** | `0x01E816` throttle_at_stop_saturated |
| `0x0C3358` | throttle_at_stop_saturated_plate_1_smoothed_margin | f32 | 1.286 | same | ([6300] - **it**) > [8CE0] | `0x01E816` throttle_at_stop_saturated |
| `0x0C335C` | throttle_zero_stuck_trim_plate_1_smoothed_margin | f32 | 0.381 | same | ([6300] + **it**) > ([842C] + [20F4])<br>([6304] + **it**) > ([842C] + [20FC]) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3360` | throttle_zero_stuck_trim_throttle_stuck_trim_sensor_1_step_up | f32 | 0.061 | same | [2140] = limit(((([6300] - [20F4]) + **it**) + [2140]), 0 to 2.5)<br>[2148] = limit(((([6304] - [20FC]) + **it**) + [2148]), 0 to 2.5) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3364` | throttle_zero_stuck_trim_throttle_stuck_trim_sensor_1_floor | f32 | 0 | same | [2140] = limit(((([6300] - [20F4]) + 0.061) + [2140]), **it** to 2.5) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3368` | throttle_zero_stuck_trim_throttle_stuck_trim_sensor_1_ceiling | f32 | 2.5 | same | [2140] = limit(((([6300] - [20F4]) + 0.061) + [2140]), 0 to **it**) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C336C` | throttle_zero_stuck_trim_throttle_stuck_trim_sensor_2_floor | f32 | 0 | same | [2148] = limit(((([6304] - [20FC]) + 0.061) + [2148]), **it** to 2.5) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3370` | throttle_zero_stuck_trim_throttle_stuck_trim_sensor_2_ceiling | f32 | 2.5 | same | [2148] = limit(((([6304] - [20FC]) + 0.061) + [2148]), 0 to **it**) | `0x01E9F0` throttle_zero_stuck_trim |
| `0x0C3374` | throttle_upper_stop_learn_motor_target_upper_limit_step_down | f32 | 7.6925 | same | ([2138] - **it**)<br>max(([2138] - **it**), 97.9235)<br>max(([6300] - 1.286), max(([2138] - **it**), 97.9235)) | `0x01EACA` throttle_upper_stop_learn |
| `0x0C3378` | throttle_upper_stop_learn_motor_target_upper_limit_number | f32 | 97.9235 | same | max(([2138] - 7.6925), **it**)<br>max(([6300] - 1.286), max(([2138] - 7.6925), **it**))<br>(max(([6300] - 1.286), max(([2138] - 7.6925), **it**)) + 0.076925) | `0x01EACA` throttle_upper_stop_learn |
| `0x0C337C` | throttle_upper_stop_learn_plate_1_smoothed_step_down | f32 | 1.286 | same | max(([6300] - **it**), max(([2138] - 7.6925), 97.9235))<br>([6300] - **it**)<br>(max(([6300] - **it**), max(([2138] - 7.6925), 97.9235)) + 0.076925) | `0x01EACA` throttle_upper_stop_learn |
| `0x0C3380` | throttle_upper_stop_learn_step_up | f32 | 0.076925 | same | (? + **it**)<br>min((max(([6300] - 1.286), max(([2138] - 7.6925), 97.9235)) + **it**), 105.616) | `0x01EACA` throttle_upper_stop_learn |
| `0x0C3384` | motor_target_upper_limit_default_value | f32 | 105.616 | same | [2138] = **it**<br>[2138] = **it** or ? | `0x01E77C` motor_target_upper_limit_default<br>`0x01EACA` throttle_upper_stop_learn |
| `0x0C3388` | throttle_offsets_learn_plate_rest_move_1_floor | f32 | -0.5 | same | [625C] = limit((([2150] - [2158]) * 1), **it** to 0.5)<br>[6260] = limit((([2160] - [2168]) * 1), **it** to 0.5) | `0x01DC9E` throttle_offsets_learn |
| `0x0C338C` | throttle_offsets_learn_plate_rest_move_1_ceiling | f32 | 0.5 | same | [625C] = limit((([2150] - [2158]) * 1), -0.5 to **it**)<br>[6260] = limit((([2160] - [2168]) * 1), -0.5 to **it**) | `0x01DC9E` throttle_offsets_learn |
| `0x0C3390` | throttle_offsets_learn_plate_rest_move_1_factor | f32 | 1 | same | [625C] = limit((([2150] - [2158]) * **it**), -0.5 to 0.5)<br>[6260] = limit((([2160] - [2168]) * **it**), -0.5 to 0.5) | `0x01DC9E` throttle_offsets_learn |
| `0x0C3394` | throttle_offsets_learn_throttle_sensor_offset_kept_floor | f32 | 9.355 | same | [20F4] = 10.384 or limit(10.384, **it** to 20.645) or ?<br>[20FC] = 10.384 or limit(10.384, **it** to 20.645) or ? | `0x01DC9E` throttle_offsets_learn |
| `0x0C3398` | throttle_offsets_learn_throttle_sensor_offset_kept_ceiling | f32 | 20.645 | same | [20F4] = 10.384 or limit(10.384, 9.355 to **it**) or ?<br>[20FC] = 10.384 or limit(10.384, 9.355 to **it**) or ? | `0x01DC9E` throttle_offsets_learn |
| `0x0C339C` | throttle_zero_idle_trim_servo_duty_percent_limit | f32 | 0 | same | **it** > \|[8D4C] - 0\| | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33A0` | throttle_zero_idle_trim_throttle_zero_trim_idle_step_down | f32 | -0.03 | same | [2104] = limit(([2104] - **it**), -0.5 to 0.5) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33A4` | throttle_zero_idle_trim_throttle_zero_trim_idle_step_up | f32 | -0.03 | same | [2104] = limit(([2104] + **it**), -0.5 to 0.5) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33A8` | throttle_zero_idle_trim_throttle_zero_trim_idle_floor | f32 | -0.5 | same | [2104] = limit(([2104] - -0.03), **it** to 0.5)<br>[2104] = limit(([2104] + -0.03), **it** to 0.5) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33AC` | throttle_zero_idle_trim_throttle_zero_trim_idle_ceiling | f32 | 0.5 | same | [2104] = limit(([2104] - -0.03), -0.5 to **it**)<br>[2104] = limit(([2104] + -0.03), -0.5 to **it**) | `0x01DF06` throttle_zero_idle_trim |
| `0x0C33B0` | plate_heat_correction_coolant_limit | f32 | 200 | same | **it** > [6350] | `0x01D540` plate_heat_correction |
| `0x0C33B4` | plate_heat_correction_idle_air_drift_added_limit_low | f32 | 0 | same | **it** > \|[8B30] - 0\| | `0x01D540` plate_heat_correction |
| `0x0C33B8` | plate_heat_correction_idle_air_drift_added_limit_high | f32 | 1 | same | **it** > \|(([8B30] + [8998]) + [8A14]) - 0\| | `0x01D540` plate_heat_correction |
| `0x0C33BC` | plate_heat_correction_plate_zero_from_idle_air_step_up | f32 | 0.01 | same | [20EC] = limit(([20EC] + **it**), -0.875 to 0.875) or ? | `0x01D540` plate_heat_correction |
| `0x0C33C0` | plate_heat_correction_plate_zero_from_idle_air_ceiling | f32 | 0.875 | same | [20EC] = limit(([20EC] + 0.01), -**it** to **it**) or ? | `0x01D540` plate_heat_correction |
| `0x0C33C4` | valve_current_battery_flag_limit_low | f32 | 8.5 | same | **it** > [4130] | `0x0207D4` valve_current_battery_flag |
| `0x0C33C8` | valve_current_battery_flag_limit_high | f32 | 9 | same | **it** > [4130] | `0x0207D4` valve_current_battery_flag |
| `0x0C33CC` | tumble_valve_positions_battery_limit | f32 | 10 | same | **it** > [4130] | `0x0209DC` tumble_valve_positions |
| `0x0C33D0` | tumble_valve_positions_limit_1 | f32 | 39.9 | same | near(..., 0, +-0.00190735) = 0<br>[6458] = max(((([44A8] - min((max(([21AC] - [6484]), [44A8]) + 0.7799), **it**)) / ...) * 100), 0) or ?<br>[645C] = max(((([44AC] - min((max(([21B4] - [6484]), [44AC]) + 0.7799), **it**)) / ...) * 100), 0) or ? | `0x0209DC` tumble_valve_positions |
| `0x0C33D4` | tumble_valve_positions_limit_2 | f32 | 0.7799 | same | near(..., 0, +-0.00190735) = 0<br>[6458] = max(((([44A8] - min((max(([21AC] - [6484]), [44A8]) + **it**), 39.9)) / ...) * 100), 0) or ?<br>[645C] = max(((([44AC] - min((max(([21B4] - [6484]), [44AC]) + **it**), 39.9)) / ...) * 100), 0) or ? | `0x0209DC` tumble_valve_positions |
| `0x0C33D8` | tumble_valve_ends_relax_tumble_valve_closed_end_1_step_up | f32 | 1.7 | same | [21AC] = min(([21AC] + **it**), 39.9) or [21AC]<br>[21B4] = min(([21B4] + **it**), 39.9) or [21B4] | `0x020E6A` tumble_valve_ends_relax |
| `0x0C33DC` | tumble_valve_positions_limit_3 | f32 | 88.6 | same | near(..., 0, +-0.00190735) = 0<br>[6458] = max(((([44A8] - min((max(([21AC] - [6484]), [44A8]) + 0.7799), 39.9)) / ...) * 100), 0) or ?<br>[645C] = max(((([44AC] - min((max(([21B4] - [6484]), [44AC]) + 0.7799), 39.9)) / ...) * 100), 0) or ? | `0x0209DC` tumble_valve_positions |
| `0x0C33E0` | tumble_valve_ends_relax_tumble_valve_open_end_1_step_down | f32 | 9.2 | same | [21BC] = max(([21BC] - **it**), 88.6) or [21BC]<br>[21C4] = max(([21C4] - **it**), 88.6) or [21C4] | `0x020E6A` tumble_valve_ends_relax |
| `0x0C33E4` | pedal_sensor_smoothing_pedal_sensor_1_smooth_smoothing | f32 | 0.25 | same | [6490] = smooth([4118], [6490], **it**) | `0x021338` pedal_sensor_smoothing |
| `0x0C33E8` | pedal_sensor_smoothing_pedal_sensor_2_smoothed_smoothing | f32 | 0.25 | same | [6494] = smooth([64C4], [6494], **it**) | `0x021338` pedal_sensor_smoothing |
| `0x0C33EC` | pedal_sensor_smoothing_pedal1_smooth_less_now_limit_1 | f32 | -0.002 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33F0` | pedal_sensor_smoothing_pedal1_smooth_less_now_limit_2 | f32 | 0.002 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33F4` | pedal_sensor_smoothing_pedal1_smooth_less_now_limit_3 | f32 | -0.2 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33F8` | pedal_sensor_smoothing_pedal1_smooth_less_now_limit_4 | f32 | 0.25 | same | **it** > [6498] | `0x021338` pedal_sensor_smoothing |
| `0x0C33FC` | pedal_zero_learn_battery_limit | f32 | 10 | same | **it** > [4130] | `0x021416` pedal_zero_learn |
| `0x0C3400` | pedal_zero_learn_speed_limit_low | f32 | 28 | same | **it** > [65FC] | `0x021416` pedal_zero_learn |
| `0x0C3404` | pedal_zero_learn_speed_limit_high | f32 | 30 | same | **it** > [65FC] | `0x021416` pedal_zero_learn |
| `0x0C3408` | pedal_zero_learn_pedal_sensor_1_as_read_limit | f32 | 0.04 | same | \|[64C0] - [6530]\| > **it** | `0x021416` pedal_zero_learn |
| `0x0C340C` | pedal_zero_learn_pedal_sensor_1_smooth_limit_1 | f32 | 5.795 | same | [6490] > **it**<br>[21D4] = **it**<br>[6514] = ? | `0x021416` pedal_zero_learn<br>`0x021150` pedal_zeros_reset |
| `0x0C3410` | pedal_zeros_reset_pedal_zero_sensor2_value | f32 | 6.535 | same | [21DC] = **it**<br>[21DC] = **it** or [21DC] or min(([21DC] + 0.0322), 6.535) or ? | `0x021150` pedal_zeros_reset<br>`0x021416` pedal_zero_learn |
| `0x0C3414` | pedal_zeros_reset_pedal_lowest_released_1_value | f32 | 6.535 | same | [21E4] = **it**<br>[21EC] = **it**<br>[21DC] = 6.535 or [21DC] or min(([21DC] + 0.0322), **it**) or ? | `0x021150` pedal_zeros_reset<br>`0x021416` pedal_zero_learn |
| `0x0C3418` | pedal_zero_learn_pedal_zero_sensor1_step_up | f32 | 0.0322 | same | [21D4] = 5.795 or [21D4] or min(([21D4] + **it**), 5.795) or ?<br>[21DC] = 6.535 or [21DC] or min(([21DC] + **it**), 6.535) or ?<br>[21E4] = 6.535 or [21E4] or ([21E4] + **it**) or ? | `0x021416` pedal_zero_learn |
| `0x0C341C` | pedal_zero_learn_pedal_sensor_1_smooth_limit_2 | f32 | 0.0322 | same | **it** > (max([6490], max(([21D4] - 0.0645), 5.63)) - [6490])<br>**it** > (max([6494], max(([21DC] - 0.0645), 6.24)) - [6494])<br>**it** > (max([6490], max(([21D4] - 0.0645), 5.63)) - 5.63) | `0x021416` pedal_zero_learn |
| `0x0C3420` | pedal_zero_learn_pedal_sensor_1_smooth_margin | f32 | 0.0645 | same | 0.0322 > (max([6490], max(([21D4] - **it**), 5.63)) - [6490])<br>0.0322 > (max([6494], max(([21DC] - **it**), 6.24)) - [6494])<br>0.0322 > (max([6490], max(([21D4] - **it**), 5.63)) - 5.63) | `0x021416` pedal_zero_learn |
| `0x0C3424` | pedal_zero_learn_pedal_zero_sensor1_number | f32 | 3.379 | same | max(([21D4] - 0.0645), **it**)<br>max([6490], max(([21D4] - 0.0645), **it**)) | `0x021416` pedal_zero_learn |
| `0x0C3428` | pedal_zero_learn_pedal_zero_sensor2_number | f32 | 2.574 | same | max(([21DC] - 0.0645), **it**)<br>max([6494], max(([21DC] - 0.0645), **it**)) | `0x021416` pedal_zero_learn |
| `0x0C342C` | pedal_zero_learn_pedal_sensor_1_smooth_limit_3 | f32 | 5.63 | same | 0.0322 > (max([6490], max(([21D4] - 0.0645), **it**)) - [6490])<br>0.0322 > (max([6490], max(([21D4] - 0.0645), **it**)) - **it**) | `0x021416` pedal_zero_learn |
| `0x0C3430` | pedal_zero_learn_pedal_sensor_2_smoothed_limit | f32 | 6.24 | same | 0.0322 > (max([6494], max(([21DC] - 0.0645), **it**)) - [6494])<br>0.0322 > (max([6494], max(([21DC] - 0.0645), **it**)) - **it**) | `0x021416` pedal_zero_learn |
| `0x0C3434` | pedal_zero_learn_pedal_sensor_2_smoothed_smoothing | f32 | 0.25 | same | smooth(min([6494], [21EC]), [21F4], **it**)<br>min(min([6494], [21EC]), smooth(min([6494], [21EC]), [21F4], **it**)) | `0x021416` pedal_zero_learn |
| `0x0C3438` | pedal_dead_travel_pedal_travel_smoothed_smoothing | f32 | 0.125 | same | [64C8] = smooth([64A0], [64C8], **it**) | `0x0217E6` pedal_dead_travel |
| `0x0C343C` | pedal_dead_travel_pedal_dead_travel_start_a_step_up | f32 | 0.01 | same | [64CC] = ([64D4] + **it** * 0.00014) | `0x0217E6` pedal_dead_travel |
| `0x0C3440` | pedal_block_start_pedal_travel_smoothed_value | f32 | 0.84 | same | [64C8] = (**it** - 0.56)<br>[64CC] = **it**<br>[64D0] = **it** | `0x02121C` pedal_block_start |
| `0x0C3444` | pedal_released_request_as_sport_pedal_limit_1 | f32 | 0.001 | same | **it** or 0.001 > [64D8] | `0x0218F6` pedal_released_flags |
| `0x0C3448` | pedal_released_request_as_sport_pedal_limit_2 | f32 | 0.001 | same | 0.001 or **it** > [64D8] | `0x0218F6` pedal_released_flags |
| `0x0C344C` | pedal_released_request_as_sport_pedal_limit_3 | f32 | 0.252 | same | **it** or 0.252 > [64D8] | `0x0218F6` pedal_released_flags |
| `0x0C3450` | pedal_released_request_as_sport_pedal_limit_4 | f32 | 0.252 | same | 0.252 or **it** > [64D8] | `0x0218F6` pedal_released_flags |
| `0x0C3454` | pedal_not_yet_floored_clear_limit | f32 | 90 | same | **it** > [64D8] | `0x0219B2` pedal_not_yet_floored_clear |
| `0x0C3458` | pedal_resting_pedal_travel_after_zero_limit_low | f32 | 0.56 | same | **it** > [64A0] | `0x0219C8` pedal_resting_check |
| `0x0C345C` | pedal_resting_pedal_travel_after_zero_limit_high | f32 | 0.568 | same | **it** > [64A0] | `0x0219C8` pedal_resting_check |
| `0x0C3460` | key_on_pressures_agree_sai_pressure_keyed_mean_limit | f32 | 58 | same | **it** > \|[6578] - [657C]\| | `0x022230` key_on_pressures_agree_check |
| `0x0C3464` | sai_pressure_offsets_stopped_atm_pressure_kept_smoothing | f32 | 0.004 | same | [2210] = limit(smooth([4108], [2210], **it**), 400 to 800)<br>smooth([4108], [2210], **it**)<br>limit(smooth([4108], [2210], **it**), 400 to 800) | `0x0224DA` sai_pressure_offsets_stopped<br>`0x022292` sai_pressure_slow_kept |
| `0x0C3468` | sai_pressure_offsets_atm_pressure_kept_floor | f32 | 400 | same | [2210] = 760 or limit([2210], **it** to 800) or ?<br>[2210] = limit(smooth([4108], [2210], 0.004), **it** to 800) | `0x022292` sai_pressure_slow_kept<br>`0x0224DA` sai_pressure_offsets_stopped |
| `0x0C346C` | sai_pressure_offsets_atm_pressure_kept_ceiling | f32 | 800 | same | [2210] = 760 or limit([2210], 400 to **it**) or ?<br>[2210] = limit(smooth([4108], [2210], 0.004), 400 to **it**) | `0x022292` sai_pressure_slow_kept<br>`0x0224DA` sai_pressure_offsets_stopped |
| `0x0C3470` | key_on_pressures_agree_battery_limit | f32 | 7 | same | **it** > [4130]<br>[4130] > **it** | `0x022230` key_on_pressures_agree_check<br>`0x022292` sai_pressure_slow_kept |
| `0x0C34B0` | wheel_speeds_filter_wheel_speed_1_smoothed_smoothing | f32 | 1 | same | [6928] = smooth([5FA8], [6928], **it**)<br>[692C] = smooth([5FA4], [692C], **it**)<br>[6930] = smooth([5FB0], [6930], **it**) | `0x025F76` wheel_speeds_filter |
| `0x0C34B4` | hard_stop_trigger_wheel_speed_1_smoothed_limit | f32 | 20 | same | **it** > [6928]<br>**it** > [692C] | `0x025FEC` hard_stop_trigger |
| `0x0C34B8` | hard_stop_trigger_wheel_speed_1_256ms_ago_limit | f32 | 10 | same | **it** > ([6938] - [6928])<br>**it** > ([693C] - [692C]) | `0x025FEC` hard_stop_trigger |
| `0x0C34BC` | hard_stop_trigger_wheel_speed_3_smoothed_limit | f32 | 20 | same | **it** > [6930]<br>**it** > [6934] | `0x025FEC` hard_stop_trigger |
| `0x0C34C0` | hard_stop_trigger_wheel_speed_3_256ms_ago_limit | f32 | 10 | same | **it** > ([6940] - [6930])<br>**it** > ([6944] - [6934]) | `0x025FEC` hard_stop_trigger |
| `0x0C34C4` | hard_stop_trigger_speed_limit | f32 | 40 | same | **it** > [65FC] | `0x025FEC` hard_stop_trigger |
| `0x0C34C8` | cold_engine_flags_clear_coolant_limit_high | f32 | 70 | same | [6350] > **it** | `0x026650` cold_engine_flags_clear |
| `0x0C34CC` | cold_engine_flags_clear_coolant_limit_low | f32 | 60 | same | [6350] > **it** | `0x026650` cold_engine_flags_clear |
| `0x0C34D0` | cold_start_latches_clear_coolant_limit_high | f32 | 70 | same | [6350] > **it** | `0x026698` cold_start_latches_clear |
| `0x0C34D4` | cold_start_latches_clear_coolant_limit_low | f32 | 60 | same | [6350] > **it** | `0x026698` cold_start_latches_clear |
| `0x0C34D8` | purge_warmup_latch_coolant_limit | f32 | 200 | same | [6350] > **it** | `0x0266E0` purge_warmup_latch |
| `0x0C34E4` | atm_estimate_atm_pressure_estimate_floor | f32 | 570 | same | [2240] = 760 or limit([42FC], **it** to 770) or ? | `0x024DE8` atm_estimate_update |
| `0x0C34E8` | atm_estimate_atm_pressure_estimate_ceiling | f32 | 770 | same | [2240] = 760 or limit([42FC], 570 to **it**) or ? | `0x024DE8` atm_estimate_update |
| `0x0C34EC` | atm_estimate_atm_pressure_estimate_step_up | f32 | 2.5 | same | ([2240] + **it**) | `0x024DE8` atm_estimate_update |
| `0x0C34F0` | atm_estimate_wide_open_coolant_limit | f32 | -30 | same | [6350] > **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C34F4` | atm_estimate_wide_open_rpm_limit_low | f32 | 1000 | same | [6624] > **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C34F8` | atm_estimate_wide_open_rpm_limit_high | f32 | 6500 | same | **it** > [6624] | `0x024EE8` atm_estimate_wide_open |
| `0x0C34FC` | atm_estimate_wide_open_atm_pressure_estimate_limit | f32 | 50 | same | ([2240] - ([620C] + [68A4])) > **it** | `0x024EE8` atm_estimate_wide_open |
| `0x0C3500` | outside_pressure_wide_open_ok_atm_est_downhill_metres_limit | f32 | 200 | same | **it** > [68B0] | `0x024F9C` outside_pressure_wide_open_ok |
| `0x0C3504` | outside_pressure_flag_atm_pressure_estimate_limit | f32 | 733 | same | [2240] > **it** | `0x0250AA` outside_pressure_flag |
| `0x0C3508` | atm_estimate_coasting_speed_limit_low | f32 | 5 | same | **it** > [65FC] | `0x0250FC` atm_estimate_coasting |
| `0x0C350C` | atm_estimate_coasting_speed_limit_high | f32 | 80 | same | [65FC] > **it** | `0x0250FC` atm_estimate_coasting |
| `0x0C3510` | unused_block_conditions_speed_limit | f32 | 0 | same | [65FC] > **it** | `0x026410` unused_block_conditions |
| `0x0C3514` | unused_block_conditions_coolant_limit_high | f32 | 200 | same | **it** > [6350] | `0x026410` unused_block_conditions |
| `0x0C3518` | unused_block_conditions_unused_airflow_sum_limit | f32 | 0 | same | [69CC] > **it** | `0x026410` unused_block_conditions |
| `0x0C351C` | unused_block_conditions_coolant_limit_low | f32 | -100 | same | [6350] > **it** | `0x026410` unused_block_conditions |
| `0x0C3524` | airflow_counter_unused_limit_1 | f32 | 0 | same | **it** > [63C4] | `0x026512` airflow_counter_unused |
| `0x0C3528` | airflow_counter_unused_limit_2 | f32 | 0 | same | **it** > [63C4] | `0x026512` airflow_counter_unused |
| `0x0C352C` | unused_request_clear_rpm_last_180deg_limit | f32 | 0 | same | **it** > [4150] | `0x026470` unused_request_clear |
| `0x0C41D0` | purge_step5_slow_open_vapour_valve_slow_open_limit | u8 | 4 | same | [6A4A] >= **it** | `0x027586` purge_step5_slow_open |
| `0x0C41D1` | purge_permission_bit7_plate_closed_passes_purge_limit | u8 | 0 | same | [6A46] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41D2` | purge_permission_bit7_limit | u8 | 0 | same | **it** = 0 | `0x0268AE` purge_permission_bit7 |
| `0x0C41D3` | purge_closed_loop_bit_passes_since_closed_loop_limit | u8 | 7 | same | [6A47] > **it** | `0x02760C` purge_closed_loop_bit |
| `0x0C41D4` | purge_step_period_purge_step_period_cell_value_1 | u8 | 24 | same | [6A26] = 24 or **it** or 24 or 24 or 24 or 12 or 2 or 2 or ?<br>returns 24 or **it** or 24 or 24 or ? | `0x026E4C` purge_step_period |
| `0x0C41D5` | purge_step_period_purge_step_period_cell_value_2 | u8 | 24 | same | [6A26] = 24 or 24 or **it** or 24 or 24 or 12 or 2 or 2 or ?<br>returns 24 or 24 or **it** or 24 or ? | `0x026E4C` purge_step_period |
| `0x0C41D6` | purge_step_period_purge_step_period_cell_value_3 | u8 | 24 | same | [6A26] = 24 or 24 or 24 or 24 or **it** or 12 or 2 or 2 or ? | `0x026E4C` purge_step_period |
| `0x0C41D7` | purge_step_period_purge_step_period_cell_value_4 | u8 | 12 | same | [6A26] = 24 or 24 or 24 or 24 or 24 or **it** or 2 or 2 or ? | `0x026E4C` purge_step_period |
| `0x0C41D8` | purge_step_period_purge_step_period_cell_value_5 | u8 | 2 | same | [6A26] = 24 or 24 or 24 or 24 or 24 or 12 or **it** or 2 or ? | `0x026E4C` purge_step_period |
| `0x0C41DA` | purge_step_period_purge_step_period_cell_value_6 | u8 | 24 | same | [6A26] = 24 or 24 or 24 or **it** or 24 or 12 or 2 or 2 or ?<br>returns 24 or 24 or 24 or **it** or ? | `0x026E4C` purge_step_period |
| `0x0C41DB` | purge_step_period_purge_step_period_cell_value_7 | u8 | 2 | same | [6A26] = 24 or 24 or 24 or 24 or 24 or 12 or 2 or **it** or ? | `0x026E4C` purge_step_period |
| `0x0C41DC` | purge_step_period_purge_step_period_cell_value_8 | u8 | 24 | same | [6A26] = **it** or 24 or 24 or 24 or 24 or 12 or 2 or 2 or ?<br>returns **it** or 24 or 24 or 24 or ? | `0x026E4C` purge_step_period |
| `0x0C41E0` | purge_permission_bit7_seconds_since_start_1024ms_limit_1 | u16 | 0 | same | [67EA] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E2` | purge_permission_bit7_seconds_since_start_1024ms_limit_2 | u16 | 0 | same | [67EA] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E4` | purge_permission_bit7_passes_since_vapour_flow_limit | u16 | 94 | same | [6A40] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E6` | purge_permission_bit7_passes_since_leak_test_limit | u16 | 94 | same | [6A42] >= **it** | `0x0268AE` purge_permission_bit7 |
| `0x0C41E8` | purge_step_period_vapour_valve_open_passes_limit | u16 | 0 | same | [6A22] >= **it** | `0x026E4C` purge_step_period |
| `0x0C41EA` | purge_wait_start_purge_wait_count_value_1 | u16 | 49 | same | [6A20] = **it** | `0x026E10` purge_wait_start |
| `0x0C41EC` | purge_wait_start_purge_wait_count_value_2 | u16 | 49 | same | [6A20] = **it** | `0x026E10` purge_wait_start |
| `0x0C41EE` | vapour_open_passes_verdict_purge_lean_trim_passes_limit | u16 | 94 | same | [6A24] >= **it** | `0x027750` vapour_open_passes_verdict |
| `0x0C41F0` | purge_step2_fixed_vapour_valve_share_value | f32 | 0 | same | [69F0] = **it** | `0x027478` purge_step2_fixed |
| `0x0C41F4` | purge_step5_slow_open_vapour_valve_share_step_up | f32 | 0.0078 | same | [69F0] = min(([69F0] + **it**), 0.5)<br>returns min(([69F0] + **it**), 0.5) or ? | `0x027586` purge_step5_slow_open |
| `0x0C41F8` | purge_step5_slow_open_vapour_valve_share_ceiling | f32 | 0.5 | same | [69F0] = min(([69F0] + 0.0078), **it**)<br>returns min(([69F0] + 0.0078), **it**) or ? | `0x027586` purge_step5_slow_open |
| `0x0C41FC` | vapour_valve_closed_loop_outside_pressure_vapour_floor | f32 | 0 | same | [6A3C] = max([6898], **it**) | `0x027538` vapour_valve_closed_loop |
| `0x0C4200` | vapour_fuel_taken_out_vapour_fuel_coolant_limit | f32 | -40 | same | **it** > [6350] | `0x0268AE` purge_permission_bit7 |
| `0x0C4204` | purge_permission_bit7_start_coolant_limit | f32 | 120 | same | **it** > [6354] | `0x0268AE` purge_permission_bit7 |
| `0x0C4208` | purge_permission_bit7_rpm_limit_1 | f32 | 1000 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C420C` | purge_permission_bit7_airflow_limit | f32 | 0.2 | same | **it** > [63C4] | `0x0268AE` purge_permission_bit7 |
| `0x0C4210` | purge_permission_bit7_outside_pressure_limit | f32 | 1000 | same | **it** > [6898] | `0x0268AE` purge_permission_bit7 |
| `0x0C4214` | purge_permission_bit7_intake_air_temp_limit | f32 | 55 | same | **it** > [6364] | `0x0268AE` purge_permission_bit7 |
| `0x0C4220` | purge_permission_bit7_rpm_limit_2 | f32 | 0 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C4224` | purge_permission_bit7_rpm_limit_3 | f32 | 0 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C4228` | purge_permission_bit7_rpm_limit_4 | f32 | 10000 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C422C` | purge_permission_bit7_rpm_limit_5 | f32 | 11000 | same | **it** > [6624] | `0x0268AE` purge_permission_bit7 |
| `0x0C4230` | purge_permission_bit7_pedal_limit_low | f32 | 105 | same | **it** > [64D8] | `0x0268AE` purge_permission_bit7 |
| `0x0C4234` | purge_permission_bit7_pedal_limit_high | f32 | 110 | same | **it** > [64D8] | `0x0268AE` purge_permission_bit7 |
| `0x0C4238` | purge_vacuum_flags_outside_pressure_margin | f32 | 10 | same | (table 0AB1A4 - **it**) > ([6898] - [620C])<br>returns table 0AB1A4 or (table 0AB1A4 - **it**) | `0x026842` purge_vacuum_flags |
| `0x0C423C` | purge_permission_bit7_speed_margin | f32 | 0 | same | (0 - **it**) > [65FC] | `0x0268AE` purge_permission_bit7 |
| `0x0C4240` | purge_permission_bit7_speed_limit | f32 | 0 | same | **it** > [65FC]<br>(**it** - 0) > [65FC] | `0x0268AE` purge_permission_bit7 |
| `0x0C4244` | purge_vacuum_flags_outside_pressure_limit_low | f32 | 440 | same | ([6898] - [620C]) > **it** | `0x026842` purge_vacuum_flags |
| `0x0C4248` | purge_vacuum_flags_outside_pressure_limit_high | f32 | 450 | same | ([6898] - [620C]) > **it** | `0x026842` purge_vacuum_flags |
| `0x0C4254` | vapour_share_fuel_ratio_lag_fast_limit | f32 | 0.8 | same | **it** > [7D5C] | `0x027132` vapour_share_step |
| `0x0C4258` | vapour_share_fuel_ratio_lag_60_limit_1 | f32 | 0.94999 | same | **it** > [7D60] | `0x027132` vapour_share_step |
| `0x0C425C` | vapour_share_fuel_ratio_lag_60_limit_2 | f32 | 1.05 | same | **it** > [7D60] | `0x027132` vapour_share_step |
| `0x0C4260` | vapour_share_fuel_ratio_lag_60_limit_3 | f32 | 1.3 | same | **it** > [7D60] | `0x027132` vapour_share_step |
| `0x0C426C` | purge_step_period_coldest_temp_since_start_limit | f32 | 40 | same | **it** > [682C] | `0x026E4C` purge_step_period |
| `0x0C4270` | purge_wait_start_coolant_limit | f32 | 35 | same | **it** > [6354] | `0x026E10` purge_wait_start |
| `0x0C4274` | purge_step_size_value_1 | f32 | 0.01 | same | [6A14] = **it** | `0x026E30` purge_step_size |
| `0x0C4278` | purge_step_size_value_2 | f32 | 0.01 | same | [6A14] = **it** | `0x026E30` purge_step_size |
| `0x0C427C` | vapour_share_cap_by_trim_limit_low | f32 | 0 | same | **it** > ? | `0x02782C` vapour_share_cap_by_trim |
| `0x0C4280` | vapour_share_cap_by_trim_limit_high | f32 | 4e-06 | same | **it** > ? | `0x02782C` vapour_share_cap_by_trim |
| `0x0C4284` | vapour_share_limits_lookup_intake_air_temp_limit_low | f32 | -40 | same | **it** > [6364] | `0x026FA8` vapour_share_limits_lookup |
| `0x0C4288` | vapour_share_limits_lookup_intake_air_temp_limit_high | f32 | -39 | same | **it** > [6364] | `0x026FA8` vapour_share_limits_lookup |
| `0x0C428C` | vapour_open_passes_verdict_fn_out_limit | f32 | 0 | same | **it** > [7D68] | `0x027750` vapour_open_passes_verdict |
| `0x0C4290` | boost_side_valve_output_outside_pressure_limit_1 | f32 | -50 | same | ([6898] - [620C]) > **it** | `0x027AB8` boost_side_valve_output |
| `0x0C4294` | boost_side_valve_output_outside_pressure_limit_2 | f32 | -50 | same | ([6898] - [620C]) > **it** | `0x027AB8` boost_side_valve_output |
| `0x0C472C` | eeprom_writeback_pass_eeprom_writeback_state_limit | u8 | 3 | same | [6C58] >= **it**<br>[721C] >= **it** | `0x02C7C0` misfire_save_write_cells<br>`0x02DC7E` permanent_codes_write_chip |
| `0x0C473D` | throttle_cutoff_test_start_plate_still_passes_limit | u8 | 4 | same | [6AE0] >= **it** | `0x02A04A` throttle_cutoff_test_start |
| `0x0C473E` | ecu_test_ten_steps_ten_step_tries_limit | u8 | 2 | same | [6ACB] >= **it** | `0x02A1BC` ecu_test_ten_steps |
| `0x0C473F` | ecu_test_ten_steps_second_chip_step_passes_limit_high | u8 | 95 | same | [6AC8] >= (? - 2) | `0x02A1BC` ecu_test_ten_steps |
| `0x0C4740` | ecu_test_second_chip_answers_argument_1 | u8 | 4 | same | argument r7 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C4741` | ecu_test_second_chip_answers_argument_2 | u8 | 8 | same | argument r7 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C4742` | ecu_test_second_chip_answers_argument_3 | u8 | 4 | same | argument r7 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C4743` | ecu_test_second_chip_answers_argument_4 | u8 | 4 | same | argument r6 of 0x02A63A: **it** | `0x02A46C` ecu_test_second_chip_answers |
| `0x0C47BC` | cold_start_monitor_enables_limit | u8 | 0 | same | **it** = 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C47D8` | p2101_test_enable_servo_on_passes_p2101_limit | u16 | 3 | same | [6ABA] >= **it** | `0x029C5A` p2101_test_enable |
| `0x0C47DA` | p2101_count_throttle_motor_pin_fault_limit | u16 | 32 | same | [6AB6] >= **it** | `0x029CBA` p2101_count |
| `0x0C47DC` | p2101_count_throttle_motor_ok_passes_limit | u16 | 125 | same | [6AB8] >= **it** | `0x029CBA` p2101_count |
| `0x0C483C` | ecu_test_second_chip_counter_second_chip_counter_still_limit | u16 | 25 | same | [6AC4] >= **it** | `0x029EFE` ecu_test_second_chip_counter |
| `0x0C483E` | ecu_test_second_chip_counter_second_chip_count_moving_limit | u16 | 250 | same | [6AC6] >= **it** | `0x029EFE` ecu_test_second_chip_counter |
| `0x0C4840` | ecu_test_throttle_cutoff_plate_moved_in_cutoff_passes_limit | u16 | 3 | same | [6ADC] >= **it** | `0x02A0C0` ecu_test_throttle_cutoff |
| `0x0C4842` | ecu_test_throttle_cutoff_plate_stayed_in_cutoff_limit | u16 | 10 | same | [6ADE] >= **it** | `0x02A0C0` ecu_test_throttle_cutoff |
| `0x0C4844` | ecu_test_ten_steps_second_chip_step_passes_limit_low | u16 | 38 | same | [6AC8] >= **it** | `0x02A1BC` ecu_test_ten_steps |
| `0x0C4846` | ecu_test_ten_steps_second_chip_step_passes_margin | u16 | 2 | same | [6AC8] >= (? - **it**) | `0x02A1BC` ecu_test_ten_steps |
| `0x0C4848` | adc_reference_level_test_adc_reference_off_looks_limit | u16 | 25 | same | [6A8C] >= **it** | `0x027D86` adc_reference_level_test |
| `0x0C484A` | adc_reference_level_test_adc_reference_ok_looks_limit | u16 | 250 | same | [6A8E] >= **it** | `0x027D86` adc_reference_level_test |
| `0x0C484C` | adc_reference_steady_test_adc_reference_jump_looks_limit | u16 | 25 | same | [6A90] >= **it** | `0x027E34` adc_reference_steady_test |
| `0x0C484E` | adc_reference_steady_test_adc_reference_steady_looks_limit | u16 | 25 | same | [6A94] >= **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4850` | adc_reference_steady_test_adc_reference_no_average_limit | u16 | 25 | same | [6A92] >= **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4852` | second_chip_fault_count_second_chip_fault_looks_limit | u16 | 6 | same | [6C40] >= **it** | `0x02BF54` second_chip_fault_count |
| `0x0C4854` | second_chip_fault_count_second_chip_quiet_looks_limit | u16 | 250 | same | [6C42] >= **it** | `0x02BF54` second_chip_fault_count |
| `0x0C4884` | catalyst_heat_estimate_seconds_since_start_limit | u16 | 186 | same | [67EE] > **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4886` | catalyst_heat_estimate_cat_heat_high_500_ms_factor | u16 | 234 | same | (**it** * 512) > [6B24] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4888` | catalyst_heat_estimate_catalyst_heat_cells_factor | u16 | 29 | same | (**it** * 512) > [6B20] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C488A` | catalyst_heat_estimate_cat_heat_low_320_ms_factor | u16 | 117 | same | (**it** * 512) > [6B2C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C488C` | catalyst_heat_estimate_cat_heat_low_260_ms_factor | u16 | 234 | same | (**it** * 512) > [6B28] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C488E` | catalyst_hot_steady_flag_cat_fuel_cut_ms_factor | u16 | 49 | same | [6B5C] > (**it** * 512) | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4890` | catalyst_hot_steady_flag_cat_pedal_released_ms_factor | u16 | 234 | same | [6B58] > (**it** * 512) | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4892` | catalyst_hot_steady_flag_cat_hot_ms_factor | u16 | 176 | same | [6B54] > (**it** * 512) | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4A56` | cold_start_condition_run_passes_limit | u16 | 1875 | same | [67EC] >= **it** | `0x02B2D0` cold_start_condition_check |
| `0x0C4A58` | cold_start_monitor_enables_margin_1 | u16 | 1 | same | 0 > (**it** + 0.5)<br>? > (**it** + 0.5)<br>0 or ((**it** + 0.5) - (? + ?)) or (**it** + 0.5) >= 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C4A5A` | cold_start_monitor_enables_margin_2 | u16 | 94 | same | 0 > (**it** + 0.5)<br>? > (**it** + 0.5)<br>0 or ((**it** + 0.5) - (? + ?)) or (**it** + 0.5) >= 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C4A5E` | cold_start_monitor_enables_margin_3 | u16 | 0 | same | 0 > (**it** + 0.5)<br>? > (**it** + 0.5)<br>0 or ((**it** + 0.5) - (? + ?)) or (**it** + 0.5) >= 0 | `0x02B334` cold_start_monitor_enables |
| `0x0C4A60` | cold_start_monitor_enables_run_passes_limit | u16 | 250 | same | [67EC] >= **it** | `0x02B334` cold_start_monitor_enables |
| `0x0C4A62` | p050e_input_filters_run_passes_limit_low | u16 | 63 | same | **it** >= [67EC] | `0x02B68E` p050e_input_filters |
| `0x0C4A64` | p050e_input_filters_run_passes_limit_high | u16 | 1875 | same | [67EC] >= **it** | `0x02B68E` p050e_input_filters |
| `0x0C4A66` | p050e_heat_run_passes_limit | u16 | 1750 | same | [67EC] >= **it** | `0x02B7C0` p050e_heat_check |
| `0x0C4A68` | p050e_heat_p050e_retard_ms_factor | u16 | 125 | same | [6BC8] > (**it** * 32) | `0x02B7C0` p050e_heat_check |
| `0x0C4A6A` | p050a_idle_p050a_idle_low_ms_factor | u16 | 156 | same | [6BD8] > (**it** * 32) | `0x02B940` p050a_idle_check |
| `0x0C4A6C` | p050a_idle_p050a_low_rpm_sum_factor | u16 | 156 | same | [6BD0] > (**it** * 32) | `0x02B940` p050a_idle_check |
| `0x0C4A6E` | p050a_idle_cold_idle_low_ms_factor | u16 | 156 | same | [6BD4] > (**it** * 32) | `0x02B940` p050a_idle_check |
| `0x0C4A70` | timing_vs_reference_monitor_p050b_timing_over_ms_factor | u16 | 156 | same | [6BE0] > (**it** * 32)<br>? = 0 | `0x02BB10` timing_vs_reference_monitor |
| `0x0C4A72` | timing_vs_reference_monitor_timing_under_reference_time_factor | u16 | 156 | same | [6BDC] > (**it** * 32) | `0x02BB10` timing_vs_reference_monitor |
| `0x0C4DDC` | ecu_test_throttle_cutoff_throttle_pos_main_unit_limit | f32 | 2 | same | **it** > ([6228] - [6AC0]) | `0x02A0C0` ecu_test_throttle_cutoff |
| `0x0C4DE0` | throttle_cutoff_test_start_throttle_pos_main_unit_limit | f32 | 2 | same | **it** > \|[6228] - [6AD8]\| | `0x02A04A` throttle_cutoff_test_start |
| `0x0C4DE4` | adc_reference_level_test_adc_reference_volts_limit_high | f32 | 2.6247 | same | \|[8DE8] - **it**\| > 0.078125<br>(**it** - 0.078125) > [6A80]<br>[6A7C] > (**it** + 0.078125) | `0x027D86` adc_reference_level_test<br>`0x027E34` adc_reference_steady_test |
| `0x0C4DE8` | adc_reference_level_test_adc_reference_volts_limit_low | f32 | 0.078125 | same | \|[8DE8] - 2.6247\| > **it**<br>(2.6247 - **it**) > [6A80]<br>[6A7C] > (2.6247 + **it**) | `0x027D86` adc_reference_level_test<br>`0x027E34` adc_reference_steady_test |
| `0x0C4DEC` | adc_reference_steady_test_adc_reference_last_limit | f32 | 0.0146484 | same | \|[6A64] - [6A88]\| > **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4DF0` | adc_reference_steady_test_adc_reference_highest_of_4_limit | f32 | 0.0292969 | same | ([6A7C] - [6A80]) > **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4DF4` | adc_reference_steady_test_limit | f32 | 0.0292969 | same | ? > **it** | `0x027E34` adc_reference_steady_test |
| `0x0C4DF8` | can_bus_fault_watch_battery_limit | f32 | 10.9 | same | [4130] > **it** | `0x016580` can_bus_fault_watch |
| `0x0C4F10` | catalyst_heat_estimate_limit_low | f32 | 0.015 | same | 1 > **it**<br>[6B4C] = ([6B4C] + ([6B34] - [6B4C]) * **it**) or ([6B4C] + ([6B34] - [6B4C]) * (**it** or 1)) | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F14` | catalyst_heat_estimate_limit_high | f32 | 0.1 | same | 1 > **it**<br>[6B50] = ([6B50] + ([6B40] - [6B50]) * **it**) or ? | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F18` | catalyst_heat_estimate_catalyst_heat_addition_value | f32 | 70 | same | [6B38] = **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F1C` | catalyst_heat_estimate_cat_heat_pressure_slow_limit_1 | f32 | 350 | same | **it** > [6B4C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F20` | catalyst_heat_estimate_cat_heat_est_last_limit | f32 | 550 | same | **it** > [6B90] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F24` | catalyst_heat_estimate_cat_heat_pressure_slow_limit_2 | f32 | 390 | same | **it** > [6B4C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F28` | catalyst_heat_estimate_cat_heat_pressure_slow_limit_3 | f32 | 500 | same | **it** > [6B4C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F2C` | catalyst_heat_estimate_cat_heat_pressure_slow_limit_4 | f32 | 320 | same | [6B4C] > **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F30` | catalyst_heat_estimate_cat_heat_pressure_slow_limit_5 | f32 | 260 | same | [6B4C] > **it** | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F34` | catalyst_heat_estimate_cat_heat_rise_5s_limit | f32 | 5 | same | **it** > [6B3C] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F38` | catalyst_heat_estimate_cat_heat_rises_limit | f32 | 2 | same | **it** > [6B44] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F3C` | catalyst_heat_estimate_cat_heat_rises_add_factor | f32 | 10 | same | [6B48] = (10 + [6B44] * **it**) or ? | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F40` | catalyst_heat_estimate_cat_heat_rises_add_value | f32 | 10 | same | [6B48] = (**it** + [6B44] * 10) or ? | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F44` | catalyst_heat_estimate_cat_heat_target_step_up | f32 | 30 | same | [6B40] = ([6B4C] + **it**) or ([6B4C] + (**it** or [6B38])) or ? | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F48` | catalyst_heat_estimate_rpm_limit | f32 | 550 | same | **it** > [6624] | `0x02ACD4` catalyst_heat_estimate |
| `0x0C4F4C` | catalyst_hot_steady_flag_catalyst_heat_est_limit_low | f32 | 450 | same | [6B30] > **it** | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C4F50` | catalyst_hot_steady_flag_catalyst_heat_est_limit_high | f32 | 460 | same | **it** > [6B30] | `0x02B0D0` catalyst_hot_steady_flag |
| `0x0C561C` | cold_start_condition_coolant_limit_low | f32 | 0 | same | **it** > [6350] | `0x02B2D0` cold_start_condition_check |
| `0x0C5620` | cold_start_condition_coolant_limit_high | f32 | 40 | same | **it** > [6350] | `0x02B2D0` cold_start_condition_check |
| `0x0C5624` | cold_start_condition_limit | f32 | 5 | same | ? > **it** | `0x02B2D0` cold_start_condition_check |
| `0x0C562C` | cold_start_condition_engine_off_seconds_keyon_limit | f32 | 0 | same | **it** > [8EAC] | `0x02B2D0` cold_start_condition_check |
| `0x0C5630` | cold_start_monitor_enables_speed_limit | f32 | 2 | same | [65FC] > **it** | `0x02B334` cold_start_monitor_enables |
| `0x0C5634` | cold_start_monitor_enables_throttle_limit | f32 | 0.37 | same | **it** > [62F8] | `0x02B334` cold_start_monitor_enables |
| `0x0C5638` | p050e_input_filters_cold_start_exhaust_heat_step_up | f32 | 150 | same | [6BC4] = ([6BC4] + (((([6BC0] + table 0AB674) + (0 * 0)) + **it**) - [6BC4]) * 0.1) or ?<br>[6BCC] = ((table 0AB688 + **it**) * table 0AB444) or ?<br>returns (((([6BC0] + table 0AB674) + (0 * 0)) + **it**) - [6BC4]) or ? | `0x02B68E` p050e_input_filters<br>`0x02B7C0` p050e_heat_check |
| `0x0C563C` | p050e_input_filters_limit_low | f32 | 0.0008 | same | 1 > **it**<br>[6BC0] = ([6BC0] + ([61FC] - [6BC0]) * **it**) or ([6BC0] + ([61FC] - [6BC0]) * (**it** or 1)) or ? | `0x02B68E` p050e_input_filters |
| `0x0C5640` | p050e_input_filters_limit_high | f32 | 0.1 | same | 1 > **it**<br>[6BC4] = ([6BC4] + (((([6BC0] + table 0AB674) + (0 * 0)) + 150) - [6BC4]) * **it**) or ? | `0x02B68E` p050e_input_filters |
| `0x0C5644` | p050e_input_filters_cold_start_exhaust_heat_factor | f32 | 0 | same | [6BC4] = ([6BC4] + (((([6BC0] + table 0AB674) + (0 * **it**)) + 150) - [6BC4]) * 0.1) or ?<br>returns (((([6BC0] + table 0AB674) + (0 * **it**)) + 150) - [6BC4]) or ? | `0x02B68E` p050e_input_filters |
| `0x0C5648` | p050e_heat_limit | f32 | 0 | same | **it** > ? | `0x02B7C0` p050e_heat_check |
| `0x0C564C` | p050e_heat_cold_start_retard_limit | f32 | 5 | same | **it** > [7FBC] | `0x02B7C0` p050e_heat_check |
| `0x0C5650` | p050a_idle_speed_target_final_margin | f32 | 0 | same | ((-100 + **it**) + [895C]) > [6624] | `0x02B940` p050a_idle_check |
| `0x0CBBEF` | learn_7904_wait_count | u8 | 1 | same | [6A44] >= **it** | `0x0267D8` purge_control_32ms |
| `0x0D2B60` | cold_start_retard_idle_speed_target_final_margin_3 | f32 | -100 | same | ((**it** + 0) + [895C]) > [6624] | `0x02B940` p050a_idle_check |
| `0x0D61CE` | throttle_phase_learn_stop_passes_with_off_limit | u16 | 625 | same | [8C9A] >= **it** | `0x01E6C4` throttle_stop_wait_flag |
| `0x0D61DC` | throttle_test_windows_ecu_test_limit_3 | u16 | 425 | same | [8C9C] >= **it** | `0x029C5A` p2101_test_enable |
| `0x0D61DE` | throttle_spring_test_target_ecu_test_limit | u16 | 425 | same | [8C9C] >= **it** | `0x02BF00` p0606_count_enable |
| `0x0D61E0` | throttle_driver_off_set_ecu_test_limit | u16 | 427 | same | [8C9C] >= **it** | `0x02A000` throttle_cutoff_test_window |
| `0x0D61E2` | throttle_test_windows_ecu_test_limit_4 | u16 | 446 | same | [8C9C] >= **it** | `0x029C5A` p2101_test_enable |
| `0x0D61E4` | throttle_motor_supply_drive_ecu_test_limit | u16 | 446 | same | [627A] >= (**it** + 8)<br>argument r5 of 0x01EF78: (**it** + 3)<br>(**it** + 3) | `0x01F20E` keyoff_rest_store<br>`0x01EDD4` keyoff_rest_pass |
| `0x0D61E6` | ecu_test_step_count_limit_4 | u16 | 1211 | same | [8C9C] >= **it** | `0x02A182` ecu_test_step_window |
| `0x0D8A64` | fuel_level_litres_fuel_sender_volts_lag_factor | u16 | 8 | same | [638C] = smooth([6388], [638C], (**it** * 0.00390625 + 0)) | `0x01FA9C` fuel_level_litres |
| `0x0D8A66` | tgv_slow_timers_tumble_valve_slow_divider_limit | u16 | 24 | same | (**it** * argument fr4) = 0<br>(**it** * argument fr4) >= 0<br>[5C84] >= **it** | `0x0133D8` tgv_motor_output<br>`0x013422` tumble_motor_line_read |
| `0x0D8A6A` | vehicle_speed_run_passes_limit | u16 | 0 | same | [67EC] >= **it** | `0x02303E` vehicle_speed_update |
| `0x0D8AA4` | tumble_motor_line_sample_tumble_motor_on_time_plus_3_step_up | u16 | 3 | same | [5C8C] = ([5C88] + **it**) | `0x013534` tumble_motor_line_sample |
| `0x0D8AA6` | tumble_motor_line_read_tumble_motor_line_check_step_down | u16 | 2 | same | [5C84] = (24 - **it**)<br>[5C8C] > (24 - **it**) | `0x013422` tumble_motor_line_read<br>`0x013534` tumble_motor_line_sample |
| `0x0D8AD4` | fuel_level_litres_fuel_sender_volts_unfiltered_step_up | f32 | 96 | same | [6388] = (([5EC0] / ([5EC0] + **it**)) * 14) | `0x01FA9C` fuel_level_litres |

## Cells in the list

| Cell | Project name |
|---|---|
| `[20AC]` | ac_factory_run_passes |
| `[20B0]` | front_o2_dry_grams_kept |
| `[20C4]` | cruise_target_B_rec |
| `[20CC]` | cruise_setpoint_A_rec |
| `[20EC]` | plate_zero_from_idle_air |
| `[20F4]` | throttle_sensor_offset_kept |
| `[20FC]` | plate_zero_sensor_2 |
| `[2104]` | throttle_zero_trim_idle |
| `[2138]` | motor_target_upper_limit_record |
| `[2140]` | throttle_stuck_trim_sensor_1 |
| `[2148]` | throttle_stuck_trim_sensor_2 |
| `[2150]` | throttle_spring_rest |
| `[2158]` | throttle_spring_rest_keyoff |
| `[2160]` | keyon_sample_rec_b |
| `[2168]` | throttle_spring_rest_keyoff_second |
| `[2184]` | coolant_at_engine_stop |
| `[21AC]` | tumble_valve_closed_end_1 |
| `[21B4]` | tumble_valve_closed_end_2 |
| `[21BC]` | tumble_valve_open_end_1 |
| `[21C4]` | tumble_valve_open_end_2 |
| `[21D4]` | pedal_zero_sensor1 |
| `[21DC]` | pedal_zero_sensor2 |
| `[21E4]` | pedal_lowest_released_1 |
| `[21EC]` | pedal_lowest_released_2 |
| `[21F4]` | pedal_released_average_2 |
| `[2200]` | outside_pressure_kept_mmhg |
| `[2208]` | air_pump_pressure_resting |
| `[2210]` | atm_pressure_kept |
| `[2218]` | pump_pressure_kept_count |
| `[2220]` | crank_signal_hold_keyon |
| `[2224]` | coldest_temp_kept |
| `[222C]` | coldest_temp_kept_2 |
| `[2234]` | coldest_temp_last_real_drive |
| `[2240]` | atm_pressure_estimate |
| `[224C]` | air_pump_pressure_rise_learned |
| `[2260]` | intake_heat_soak_cell |
| `[2268]` | intake_air_at_key_off |
| `[2270]` | outside_air_estimate_cell |
| `[2F80]` | air_pump_off_passes |
| `[365C]` | air_pump_time_1 |
| `[40C0]` | front_sensor_ohms_now |
| `[40C8]` | front_o2_resistance_ohms |
| `[4108]` | air_pump_pressure_mmhg |
| `[4118]` | pedal1_scaled |
| `[4130]` | battery_voltage |
| `[4150]` | rpm_last_180deg |
| `[42FC]` | manifold_pressure_4ms |
| `[43FC]` | rear_o2_volts_raw |
| `[44A8]` | tumble_valve_1_opening |
| `[44AC]` | tumble_valve_2_opening |
| `[44B4]` | plate_sensor_1_opening |
| `[44B8]` | plate_sensor_2_opening |
| `[5BD8]` | ac_off_time_wanted |
| `[5BDA]` | passes_since_ac_pedal_cut |
| `[5BDC]` | ac_passes_since_switch |
| `[5BDE]` | ac_near_stall_wait_5BDE |
| `[5BDF]` | ac_brake_presses |
| `[5BE0]` | ac_brake_presses_b |
| `[5BEC]` | ac_pedal_edge_limit |
| `[5BF4]` | ac_too_hot_passes |
| `[5BF6]` | passes_since_brake_press_a |
| `[5BF8]` | passes_since_brake_press_b |
| `[5BFA]` | ac_on_passes |
| `[5BFB]` | ac_start_allowed_passes |
| `[5BFC]` | ac_wanted_passes |
| `[5BFF]` | brake_press_count_a_last_pass |
| `[5C00]` | brake_press_count_b_last_pass |
| `[5C10]` | front_heater_duty_wanted |
| `[5C14]` | front_heater_duty_smoothed |
| `[5C18]` | front_o2_heater_duty_value_2 |
| `[5C1C]` | front_o2_heater_duty_value_3 |
| `[5C20]` |  |
| `[5C2C]` | front_heater_duty_at_start |
| `[5C30]` | front_o2_heater_output_value |
| `[5C34]` | pedal_change_32ms |
| `[5C3C]` | front_o2_dry_grams |
| `[5C40]` | front_sensor_heater_ready_passes |
| `[5C4C]` | front_sensor_ohms_at_start |
| `[5C54]` | front_heater_battery_factor |
| `[5C64]` | front_o2_heater_duty_passes |
| `[5C66]` | heater_passes_since_pedal_step |
| `[5C68]` | passes_since_front_sensor_dry |
| `[5C84]` | tumble_motor_line_check_calls |
| `[5C88]` | tumble_motor_on_time_in_use |
| `[5C8C]` | tumble_motor_on_time_plus_3 |
| `[5C98]` | wastegate_duty_pct |
| `[5CA8]` | target_boost_mmhg_absolute |
| `[5CB4]` | wg_duty_before_cap |
| `[5CBC]` | wg_duty_cap |
| `[5CC0]` | wg_duty_cap_last_pass |
| `[5CDC]` | wg_duty_normal |
| `[5CE0]` | wg_duty_second_ceiling_unused |
| `[5CE8]` | target_boost_map_value |
| `[5CEC]` | target_boost_coolant_factor |
| `[5CF0]` | target_boost_outside_pressure_factor |
| `[5CF4]` | target_boost_by_gear_factor |
| `[5CF8]` | target_boost_intake_air_factor |
| `[5CFC]` | target_boost_first_gear_factor |
| `[5D23]` | msg600_constant_42 |
| `[5D24]` | can_600_indicator_hold |
| `[5D64]` | plate_idle_opening |
| `[5D74]` | cold_start_passes |
| `[5D94]` | f32_5D94_map_excess |
| `[5D9E]` | torque_cap_delay |
| `[5DA3]` | cut_blocked_torque_cap |
| `[5DC0]` | shift_hint_on_passes |
| `[5DC2]` | shift_hint_steady_passes |
| `[5DC4]` | shift_hint_on_rpm |
| `[5DC8]` | shift_hint_off_rpm |
| `[5DCC]` | shift_hint_load |
| `[5DE4]` | msg_speed_last_pass |
| `[5DE8]` | speed_change |
| `[5DEC]` | sidrive_reset_passes |
| `[5E20]` | passes_after_start_request |
| `[5E34]` | shift_hint_rpm_by_load |
| `[5E38]` | shift_hint_drop |
| `[5E3C]` | pedal_released_passes_5E3C |
| `[5E46]` | ignition_on_passes |
| `[5E4A]` | network_trouble_passes |
| `[5EC0]` | fuel_sender_ohms |
| `[5EDA]` | option_number_2 |
| `[5EF5]` | msg_start_wait_passes |
| `[5EF8]` | blower_level_from_514 |
| `[5F08]` | rx514_equipment_a_yes_count |
| `[5F09]` | rx514_equipment_a_no_count |
| `[5F0A]` | rx514_equipment_b_yes_count |
| `[5F0C]` | rx514_cruise_unit_bit_one_count |
| `[5F0D]` | rx514_cruise_unit_bit_zero_count |
| `[5F10]` | rx514_gear_set_bit_one_count |
| `[5F30]` | cruise_unit_target_speed |
| `[5F64]` | brake_unit_speed_1_raw |
| `[5F68]` | brake_unit_speed_2_raw |
| `[5F6C]` | brake_unit_speed_3_raw |
| `[5FA0]` | brake_unit_speed_1 |
| `[5FA4]` | wheel_speed_1 |
| `[5FA8]` | wheel_speed_2 |
| `[5FB0]` | brake_unit_speed_5 |
| `[5FB4]` | rx512_up_down_count |
| `[5FDA]` | cruise_main_pressed_passes |
| `[5FDC]` | cruise_rearm_passes |
| `[5FDE]` | passes_since_resume_request |
| `[5FE0]` | cruise_set_pressed_passes |
| `[5FE2]` | cruise_resume_button_held_passes |
| `[5FE4]` | cruise_brake_held_passes |
| `[5FE6]` | cruise_brake_contact_2_held_passes |
| `[5FE8]` | cruise_clutch_held_passes |
| `[5FEA]` | distance_button_pressed_passes |
| `[5FEC]` | stalk_in_range_passes |
| `[5FEE]` | cruise_neutral_held_passes |
| `[5FF0]` | cruise_buttons_free_passes |
| `[5FFC]` | cruise_speed |
| `[6000]` | cruise_speed_last |
| `[6050]` | cruise_speed_change |
| `[6054]` | cruise_speed_change_smoothed |
| `[6058]` | wheel_speed_mean_rx513 |
| `[605C]` | cruise_speed_unsmoothed |
| `[6064]` | cruise_rpm_smoothed |
| `[606A]` | cruise_speed_call_divider |
| `[606C]` | cruise_speed_disagree_looks |
| `[6070]` | cruise_climb_factor |
| `[6078]` | cruise_gain_G_rec |
| `[6080]` | cruise_integrator_U_rec |
| `[6088]` | hold_power_demand |
| `[6090]` | cruise_prop_term |
| `[6094]` | cruise_road_load |
| `[6098]` | cruise_step_power |
| `[609C]` | cruise_demand |
| `[60AC]` | cruise_torque_floor |
| `[60B0]` | cruise_hold_gain_factor_lag |
| `[60B4]` | cruise_outside_pressure_factor |
| `[60BC]` | cruise_hold_start_power |
| `[60C4]` | cruise_direct_part_by_error |
| `[60C8]` | cruise_gear_factor_a |
| `[60CC]` | cruise_direct_part_speed_factor |
| `[60D0]` | cruise_rec_AACEC_value |
| `[60D4]` | cruise_gear_factor_b |
| `[60F0]` | cruise_climb_table_value |
| `[60F4]` | cruise_sum_gain_by_change |
| `[6100]` | cruise_target_last |
| `[6104]` | cruise_target_last_gain |
| `[610C]` | cruise_torque_before_limit |
| `[6110]` | cruise_sum_band_by_speed |
| `[6114]` | cruise_half_a_passes_left |
| `[6116]` | cruise_half_b_passes_left |
| `[6118]` | cruise_output_countdown |
| `[611A]` | target_steady_passes_a |
| `[611C]` | target_steady_passes_b |
| `[611E]` | cruise_sum_full_passes |
| `[6120]` | passes_since_pedal_pressed_cruise |
| `[6122]` | cruise_no_vacuum_passes |
| `[6124]` | cruise_target_steady_passes |
| `[612C]` | cruise_S_prev_body |
| `[6134]` | cruise_set_speed_lowest |
| `[6138]` | cruise_set_speed_highest |
| `[613C]` | cruise_set_speed_step |
| `[6140]` | cruise_step_up_kmh |
| `[6144]` | cruise_step_down_kmh |
| `[6148]` | driver_override_passes |
| `[614A]` | cruise_deviation_counter |
| `[614C]` | set_button_passes |
| `[614E]` | resume_button_passes |
| `[6150]` | cruise_stuck_button_passes |
| `[6152]` | cruise_speed_jump_looks |
| `[6153]` | cruise_rise_counter |
| `[6170]` | cruise_deviation_flag |
| `[617C]` | no_crank_request_passes |
| `[617E]` | keyon_set_button_passes |
| `[6180]` | keyon_resume_button_passes |
| `[6188]` | cruise_speed_check_divider |
| `[618A]` | set_held_repeat |
| `[618C]` | resume_held_repeat |
| `[618E]` | set_speed_down_repeat |
| `[6190]` | resume_down_repeat |
| `[6192]` | set_speed_retake_passes |
| `[6194]` | set_speed_retake_passes_unit |
| `[6196]` | cruise_unit_no_braking_passes |
| `[61B0]` | cruise_target_speed |
| `[61B4]` | cruise_target_move_passes |
| `[61BA]` | cruise_lamp_blink_passes |
| `[61BE]` | cruise_lamp_ignition_passes |
| `[61C6]` | cruise_unit_fault_passes |
| `[61E4]` | equipment_bits_1 |
| `[61E5]` | equipment_code |
| `[61E6]` | equipment_bits_3 |
| `[61F4]` | option_byte_zero |
| `[61FC]` | manifold_pressure_mean |
| `[6200]` | manifold_mean_change |
| `[620C]` | manifold_pressure |
| `[6210]` | manifold_pressure_minus_outside |
| `[6224]` | plate_heat_correction_wait |
| `[6226]` | plate_heat_step_passes |
| `[6228]` | throttle_pos_main_unit |
| `[622C]` | throttle_pos_second_unit |
| `[6242]` | throttle_plate_counts |
| `[6250]` | throttle_closed_override_passes |
| `[625C]` | plate_rest_move_1 |
| `[6260]` | plate_rest_move_2 |
| `[6264]` | throttle_closed_stop_inverted |
| `[6268]` | idle_air_at_upper_limit_passes |
| `[626A]` | idle_air_at_lower_limit_passes |
| `[626C]` | passes_since_throttle_zero_trim |
| `[6270]` | plate_stop_mean |
| `[6274]` | plate_stop_mean_2 |
| `[6278]` | throttle_on_stop_passes |
| `[627A]` | keyoff_passes_after_stop |
| `[6288]` | throttle_pushed_shut_passes |
| `[628A]` | throttle_push_open_no_move_passes |
| `[628C]` | throttle_sensor_1_last |
| `[6290]` | throttle_sensor_2_last |
| `[6298]` | plate_key_on_mean |
| `[62A0]` | plate_key_off_mean |
| `[62B0]` | plate_1_sample_newest |
| `[62CC]` | keyon_measure_passes |
| `[62D4]` | throttle_plate_measured_P13 |
| `[62DC]` | throttle_plate_angle |
| `[62E4]` | plate_change_2calls |
| `[62F8]` | plate_opening_above_idle_plate |
| `[6300]` | plate_1_smoothed |
| `[6304]` | plate_2_smoothed |
| `[6308]` | throttle_sensor_1_smoothed |
| `[630C]` | throttle_sensor_2_smoothed |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_at_start |
| `[6364]` | intake_air_temp |
| `[636C]` | adc_30_volts_smoothed |
| `[6370]` | adc_30_volts |
| `[637C]` | fuel_level_avg |
| `[6380]` | fuel_level_slow |
| `[6388]` | fuel_sender_volts_unfiltered |
| `[638C]` | fuel_sender_volts_lag |
| `[6394]` | fuel_level_sample_passes |
| `[6396]` | fuel_level_samples |
| `[63A0]` | rear_o2_volts |
| `[63AD]` | rear_o2_high_count |
| `[63C0]` | maf_window_mid_gps |
| `[63C4]` | mass_airflow_gps |
| `[63CC]` | airflow_half_lag_32ms |
| `[63D8]` | airflow_plain_copy |
| `[63DC]` | load_raw_by_map_rpm |
| `[63E0]` | load_raw_by_rpm |
| `[63E4]` | load_from_maf_limited |
| `[63E8]` | load_before_last_smoothing |
| `[63EC]` | load_limit_in_use |
| `[63F0]` | maf_intake_air_factor |
| `[63F8]` | engine_load |
| `[6400]` | load_limit_for_hot_fuel |
| `[6408]` | load_from_maf_corrected |
| `[640C]` | load_from_pressure_at_start |
| `[6410]` | start_load_over_maf_load |
| `[6414]` | start_load_factor |
| `[6418]` | throttle_lift_latch_passes |
| `[6419]` | pressure_low_count |
| `[6438]` | airflow_change_call_divider |
| `[6454]` | cam_valve_zero_passes |
| `[6458]` | tumble_valve_1_open_pct |
| `[645C]` | tumble_valve_2_open_pct |
| `[6470]` | tgv_shut_passes |
| `[6472]` | tumble_valve_1_shut_passes |
| `[6474]` | tumble_valve_2_shut_passes |
| `[6476]` | tgv_not_shut_passes |
| `[6478]` | tumble_valves_open_passes |
| `[647A]` | tgv_2_open_end_passes |
| `[6484]` | tgv_shut_end_step |
| `[6490]` | pedal_sensor_1_smooth |
| `[6494]` | pedal_sensor_2_smoothed |
| `[6498]` | pedal1_smooth_less_now |
| `[64A0]` | pedal_travel_after_zero |
| `[64C0]` | pedal_sensor_1_as_read |
| `[64C4]` | pedal_sensor_2_as_read |
| `[64C8]` | pedal_travel_smoothed |
| `[64CC]` | pedal_dead_travel_start_a |
| `[64D0]` | pedal_dead_travel_start_b |
| `[64D4]` | pedal_dead_travel_last |
| `[64D8]` | accel_pedal |
| `[64F0]` | pedal_released_passes |
| `[64F2]` | pedal_not_let_go_fast_passes |
| `[6514]` | pedal1_rest_inverted |
| `[6530]` | pedal_sensor_1_last_zero_pass |
| `[6534]` | pedal_steady_passes |
| `[6540]` | front_o2_lambda_lag |
| `[6544]` | front_lambda_smooth_a |
| `[6548]` | front_lambda_smooth_b |
| `[655C]` | sai_pressure_slow |
| `[6568]` | air_pump_line_mid_pressure |
| `[656C]` | pump_pressure_change |
| `[6570]` | air_pump_line_pressure |
| `[6578]` | sai_pressure_keyed_mean |
| `[657C]` | pressure_mean_at_key_on |
| `[6580]` | keyoff_pump_pressure |
| `[65DC]` | switch_block_passes |
| `[65DE]` | wiper_hold_passes_left |
| `[65E1]` | clutch_release_count |
| `[65E2]` | ac_pressure_pin_steady_passes |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6628]` | rpm_lag_k03125_capped |
| `[662C]` | rpm_lag_k05 |
| `[6630]` | rpm_lag_slow |
| `[6634]` | rpm_change |
| `[6788]` | pedal_cell_64D8_lag_k018 |
| `[678C]` | pedal_cell_abs_deviation |
| `[6794]` | rec8_rpm_lag_k_0AAFAC |
| `[679C]` | rec8_rpm_map_speed_mode_filtered |
| `[67A4]` | map_rpm_offset |
| `[67EA]` | seconds_since_start_1024ms |
| `[67EC]` | passes_since_cranking |
| `[67EE]` | seconds_since_start |
| `[67F8]` | idle_target_at_start |
| `[6810]` | gear_estimate |
| `[6812]` | gear_steady |
| `[6828]` | gear_estimate_same_passes |
| `[682C]` | coldest_temp_since_start_cell |
| `[6830]` | coldest_temperature_running |
| `[6834]` | passes_over_50_kmh_cold |
| `[6898]` | atm_pressure_current |
| `[68A4]` | plate_pressure_drop |
| `[68B0]` | atm_est_downhill_metres |
| `[68BC]` | engine_stopped_passes |
| `[68BE]` | overrun_cut_passes |
| `[68C0]` | coasting_downhill_passes |
| `[68C2]` | wide_open_passes |
| `[68CC]` | air_pump_rise_sum |
| `[68D4]` | air_pump_volume_flow |
| `[68DC]` | air_pump_rise_ratio |
| `[68E0]` | air_pump_flow_from_table |
| `[68E8]` | air_pump_test_samples |
| `[68EA]` | air_pump_test_samples_mean |
| `[6900]` | air_pump_test_wait_first |
| `[6902]` | air_pump_test_wait_normal |
| `[6904]` | air_pump_test_wait_8E69 |
| `[6906]` | air_pump_after_cut_passes_left |
| `[690C]` | intake_air_smoothed_soak |
| `[6910]` | intake_temp_smooth_change |
| `[6918]` | intake_heat_limit |
| `[691C]` | heat_soak_count |
| `[6928]` | wheel_speed_1_smoothed |
| `[692C]` | wheel_speed_2_smoothed |
| `[6930]` | wheel_speed_3_smoothed |
| `[6934]` | wheel_speed_4_smoothed |
| `[6938]` | wheel_speed_1_256ms_ago |
| `[693C]` | wheel_speed_2_256ms_ago |
| `[6940]` | wheel_speed_3_256ms_ago |
| `[6944]` | wheel_speed_4_256ms_ago |
| `[69CC]` | unused_airflow_sum |
| `[69D0]` | unused_crank_step_counter |
| `[69E0]` | unused_hold_time |
| `[69F0]` | vapour_valve_share |
| `[69F4]` | vapour_flow_gps |
| `[6A14]` | purge_step |
| `[6A20]` | purge_wait_count |
| `[6A22]` | vapour_valve_open_passes |
| `[6A24]` | purge_lean_trim_passes |
| `[6A26]` | purge_step_period_cell |
| `[6A3C]` | outside_pressure_vapour_valve |
| `[6A40]` | passes_since_vapour_flow_test |
| `[6A42]` | passes_since_leak_test_6A42 |
| `[6A44]` | purge_slow_part_passes |
| `[6A46]` | plate_closed_passes_purge |
| `[6A47]` | passes_since_closed_loop_purge |
| `[6A4A]` | vapour_valve_slow_open_passes |
| `[6A64]` | adc_reference_last |
| `[6A7C]` | adc_reference_highest_of_4 |
| `[6A80]` | adc_reference_lowest_of_4 |
| `[6A88]` | adc_reference_mean_used |
| `[6A8C]` | adc_reference_off_looks |
| `[6A8E]` | adc_reference_ok_looks |
| `[6A90]` | adc_reference_jump_looks |
| `[6A92]` | adc_reference_no_average_looks |
| `[6A94]` | adc_reference_steady_looks |
| `[6AB6]` | p2101_bad_passes |
| `[6AB8]` | throttle_motor_ok_passes |
| `[6ABA]` | servo_on_passes_p2101 |
| `[6AC0]` | plate_at_cutoff_test |
| `[6AC4]` | second_chip_counter_still |
| `[6AC6]` | second_chip_count_moving_looks |
| `[6AC8]` | second_chip_step_passes |
| `[6ACB]` | ten_step_tries |
| `[6AD8]` | plate_last_pass |
| `[6ADC]` | plate_moved_in_cutoff_passes |
| `[6ADE]` | plate_stayed_in_cutoff_passes |
| `[6AE0]` | plate_still_passes |
| `[6B20]` | catalyst_heat_cells |
| `[6B24]` | cat_heat_high_500_ms |
| `[6B28]` | cat_heat_low_260_ms |
| `[6B2C]` | cat_heat_low_320_ms |
| `[6B30]` | catalyst_heat_est |
| `[6B34]` | cat_heat_pressure_in |
| `[6B38]` | catalyst_heat_addition |
| `[6B3C]` | cat_heat_rise_5s |
| `[6B40]` | cat_heat_target |
| `[6B44]` | cat_heat_rises |
| `[6B48]` | cat_heat_rises_add |
| `[6B4C]` | cat_heat_pressure_slow |
| `[6B50]` | cat_heat_smooth |
| `[6B54]` | cat_hot_ms |
| `[6B58]` | cat_pedal_released_ms |
| `[6B5C]` | cat_fuel_cut_ms |
| `[6B90]` | cat_heat_est_last |
| `[6BC0]` | cold_start_pressure_slow |
| `[6BC4]` | cold_start_exhaust_heat |
| `[6BC8]` | p050e_retard_ms |
| `[6BCC]` | p050e_least_heat |
| `[6BD0]` | p050a_idle_good_ms |
| `[6BD4]` | cold_idle_low_ms |
| `[6BD8]` | p050a_idle_low_ms |
| `[6BDC]` | timing_under_reference_time |
| `[6BE0]` | p050b_timing_over_ms |
| `[6C40]` | second_chip_fault_looks |
| `[6C42]` | second_chip_quiet_looks |
| `[6C58]` | misfire_save_wrong_tries |
| `[721C]` | permanent_codes_write_state |
| `[77C8]` | cl_lambda_target_out |
| `[7C9D]` | overrun_cut_on |
| `[7D04]` | torque_cap_percent |
| `[7D5C]` | fuel_ratio_lag_fast |
| `[7D60]` | fuel_ratio_lag_60 |
| `[7D68]` | fn_03CD4A_out |
| `[7FBC]` | cold_start_retard |
| `[842C]` | final_plate_target |
| `[8798]` | idle_air_plate |
| `[895C]` | idle_speed_target_final |
| `[8998]` | idle_feedback_air_term |
| `[8A14]` | idle_air_learned_sum |
| `[8B30]` | idle_air_drift_added |
| `[8C98]` | passes_with_65A9_on |
| `[8C9A]` | passes_with_65A9_off |
| `[8C9C]` | ecu_test_step |
| `[8CE0]` | motor_position_target |
| `[8D4C]` | servo_duty_percent |
| `[8DE4]` | front_o2_lambda |
| `[8DE8]` | adc_reference_volts |
| `[8EAC]` | engine_off_seconds_keyon |
