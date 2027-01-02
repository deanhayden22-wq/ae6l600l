# Numbers no definition names: Open loop, idle fuel, fuel cuts, torque cuts

419 single numbers read by the code at `0x036000`..`0x03FFFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow; "or ?" at the end: on another path something else is stored there.
* "[cell] = **it**" can be a store or the question "is it equal?"; both are written alike.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
**What stands out**

* **The tune changed none of these numbers.** 20.19c and 20.19e carry the stock value in every row.
* **Fuel after an overrun cut:** `0x0CC410`..`0x0CC41C` = 0.15, all four the same.
* **Overrun cut, resume speed:** the adders on top of the defined table are `0x0CC4B0` = 300, `0x0CC4B8` = 1100, `0x0CC4C0` = 1000 and `0x0CC4C8` = 600 rpm, each used only under its own condition.
* **Boost-limit fuel cut:** it lets go 168 mmHg (3.2 psi) under its limit (`0x0CC534`). Item 418: in 20.19c/e a pressure sensor code comes first.
* **Parked rev limit** (item 223): 5600 / 4000 / 2600 rpm, fuel back under 1250 rpm (`0x0CC588`..`0x0CC5AC`).
* **Throttle fault cut** (item 223): the engine is held at or under 3000 rpm or 1000 rpm (`0x0CC5C0`, `0x0CC5CC`), only with a throttle fault.
* **Fuel balance between cylinders at idle:** at most 3 % (`0x0CC3BC`, `0x0CC3C0`), under 900 rpm and load 0.5, coolant from 70 °C.
* **Exhaust temperature estimate:** 930 (`0x0CC210`, `0x0CC214`) is the limit above which the wait before open loop is dropped. The wait is 0 in the tune anyway.
* **Not in use, all zero:** `0x0CC2F4`..`0x0CC348` (a coolant and air temperature fuel factor and a neutral-gear trim) and `0x0CC350`..`0x0CC3A0` (an idle fuel correction).
* **Second speed limiter:** needs 10000 rpm (`0x0CC530`), so it never acts.
<!-- notes -->

| Address | Name | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|---|
| `0x0C1491` | closed_throttle_timing_limit | u8 | 0 | same | **it** = 1 | `0x03FCA2` closed_throttle_timing_calc |
| `0x0C2220` | rpm_banded_count_threshold_ladder_overrun_delay_add_1_value | u16 | 625 | same | [7C84] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C2222` | rpm_banded_count_threshold_ladder_overrun_delay_add_step_2_value | u16 | 625 | same | [7C86] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C2224` | rpm_banded_count_threshold_ladder_overrun_delay_add_a_value | u16 | 625 | same | [7C88] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C2226` | rpm_banded_count_threshold_ladder_overrun_delay_add_b_value | u16 | 625 | same | [7C8A] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C30C0` | quiet_pressure_store_tank_pressure_test_wait_limit | u16 | 78 | same | [7E70] >= **it** | `0x03E6E0` quiet_pressure_store |
| `0x0C30C2` | atm_estimate_slow_copy_atm_kept_passes_limit | u16 | 16 | same | [68A0] >= **it** | `0x03E77E` atm_estimate_slow_copy |
| `0x0C34DC` | atm_estimate_slow_copy_test_pressure_smoothing | f32 | 0.0313 | same | [7E68] = smooth([7E64], [7E68], **it**)<br>returns 0x05CC9A() or smooth([7E64], [7E68], **it**) | `0x03E77E` atm_estimate_slow_copy |
| `0x0C34E0` | quiet_pressure_store_vapour_flow_gps_limit | f32 | 100 | same | **it** > [69F4] | `0x03E6E0` quiet_pressure_store |
| `0x0C4200` | vapour_fuel_taken_out_vapour_fuel_coolant_limit | f32 | -40 | same | **it** > [7A68] | `0x0371E6` vapour_fuel_taken_out_update |
| `0x0C56B4` | leak_test_out1_soak_leak_test_pressure_limit_low | f32 | -38.303 | same | [AC6C] > **it** | `0x03E2BC` leak_test_out1_soak |
| `0x0C56B8` | leak_test_out1_soak_leak_test_pressure_limit_high | f32 | -36.96 | same | [AC6C] > **it** | `0x03E2BC` leak_test_out1_soak |
| `0x0C56BC` | leak_test_out2_soak_leak_test_pressure_limit_low | f32 | -38.303 | same | [AC6C] > **it** | `0x03E4C4` leak_test_out2_soak |
| `0x0C56C0` | leak_test_out2_soak_leak_test_pressure_limit_high | f32 | -36.96 | same | [AC6C] > **it** | `0x03E4C4` leak_test_out2_soak |
| `0x0CBBD8` | post_cut_hold_count_crank_step_two_turns_value_1 | u8 | 0 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBD9` | post_cut_hold_count_crank_step_two_turns_value_2 | u8 | 6 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBDA` | post_cut_hold_count_crank_step_two_turns_value_3 | u8 | 12 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBDB` | post_cut_hold_count_crank_step_two_turns_value_4 | u8 | 18 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBF2` | ol_enrichment_limit | u8 | 90 | same | **it** = 90 | `0x03606C` ol_enrichment_update |
| `0x0CBBF3` | hot_enrichment_load_gate_hot_enrich_load_passes_a_limit | u8 | 6 | same | [7A3F] >= **it** | `0x036F76` hot_enrichment_load_gate |
| `0x0CBBF4` | hot_enrichment_load_gate_hot_enrich_load_passes_b_limit | u8 | 0 | same | [7A40] >= **it** | `0x036F76` hot_enrichment_load_gate |
| `0x0CBBF5` | vapour_flow_share_vapour_fuel_start_passes_limit | u8 | 23 | same | [7A50] >= **it** | `0x03726A` vapour_flow_share_calc |
| `0x0CBBF6` | vapour_flow_lag_gain_vapour_lag_passes_a_limit | u8 | 16 | same | [7A51] > **it** | `0x037492` vapour_flow_lag_gain |
| `0x0CBBF7` | vapour_flow_lag_gain_vapour_lag_passes_b_limit | u8 | 16 | same | [7A52] > **it** | `0x037492` vapour_flow_lag_gain |
| `0x0CBBF8` | cylinder_balance_gate_limit | u8 | 1 | same | **it** = 1 | `0x037604` cylinder_balance_gate |
| `0x0CBBF9` | cylinder_balance_gate_stable_pass_count_limit | u8 | 38 | same | [7AB0] >= **it** | `0x037604` cylinder_balance_gate |
| `0x0CBBFA` | cylinder_balance_addend_limit_low | u8 | 1 | same | ? > **it** | `0x037710` cylinder_balance_addend |
| `0x0CBBFB` | cylinder_balance_addend_limit_high | u8 | 2 | same | ? >= **it** | `0x037710` cylinder_balance_addend |
| `0x0CBBFC` | neutral_fuel_mode_limit | u8 | 0 | same | **it** = 0<br>**it** = 16 | `0x038002` neutral_fuel_mode |
| `0x0CBBFD` | trip_trim_off_store_limit_high | u8 | 32 | same | [7AF1] >= **it** | `0x038076` trip_trim_off_store |
| `0x0CBBFE` | fuel_addend_never_on_fn382C2_cnt8_limit | u8 | 0 | same | [7B3C] >= **it** | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CBBFF` | tumble_valve_fuel_hold_argument_1 | u8 | 4 | same | argument r5 of 0x03949E: **it** | `0x038E64` tumble_valve_fuel_hold |
| `0x0CBC00` | tumble_valve_fuel_hold_argument_2 | u8 | 0 | same | argument r5 of 0x03949E: **it** | `0x038E64` tumble_valve_fuel_hold |
| `0x0CBC01` | tumble_valve_fuel_hold_argument_3 | u8 | 8 | same | argument r5 of 0x03949E: **it** | `0x038E64` tumble_valve_fuel_hold |
| `0x0CBC02` | tumble_valve_fuel_hold_argument_4 | u8 | 0 | same | argument r5 of 0x03949E: **it** | `0x038E64` tumble_valve_fuel_hold |
| `0x0CBC03` | post_cut_wait_count_value | u8 | 0 | same | [7BD0] = **it** | `0x039868` post_cut_wait_count |
| `0x0CBC04` | plate_window_by_air_gear_estimate_limit | u8 | 2 | same | **it** > [6810] | `0x0399FE` plate_window_by_air_update |
| `0x0CBC05` | rpm_step_limit | u8 | 0 | same | **it** = 0<br>**it** = 1<br>**it** = 2 | `0x039B1E` rpm_step_check |
| `0x0CBC06` | air_pump_fuel_limit_high | u8 | 1 | same | **it** = 0 | `0x039F42` air_pump_fuel_calc |
| `0x0CBC07` | tipin_factor_start_tipin_factor_d_countdown_value | u8 | 1 | same | [7C62] = **it**<br>returns **it** or stopped? | `0x03A5E4` tipin_factor_start<br>`0x03A97A` tipin_dfactor_reseed_and_counter_clear |
| `0x0CBC0A` | overrun_count_limit | u8 | 128 | same | **it** = -128 | `0x03B3DA` overrun_count_writer |
| `0x0CBC0B` | speed_limit_speed_limit_active_passes_limit | u8 | 3 | same | [7CE7] > **it**<br>[7CE7] = **it** | `0x03BB6C` speed_limit_check |
| `0x0CBC0C` | speed_limit_speed_limit_quiet_passes_limit | u8 | 3 | same | [7CE6] > **it**<br>[7CE6] = **it** | `0x03BB6C` speed_limit_check |
| `0x0CBC0E` | gearbox_cut_round_limit | u8 | 1 | same | **it** = 0 | `0x03C8FE` gearbox_cut_round |
| `0x0CBC0F` | vapour_fuel_share_learn_limit | u8 | 0 | same | **it** = 0 | `0x03CD4A` vapour_fuel_share_learn |
| `0x0CBC10` | vapour_fuel_share_vapour_step_passes_limit | u8 | 100 | same | [7D7A] >= **it**<br>[7D78] >= **it** | `0x03CFDA` vapour_fuel_share_step<br>`0x03D23A` vapour_fuel_share_step_step |
| `0x0CBC42` | afl_start_wait_afl_gate_vapour_state_limit_low | u16 | 88 | same | [6A22] >= **it** | `0x03D21A` fuel_ratio_up_step |
| `0x0CBC5E` | ol_delay_word_value_1 | u16 | 1250 | same | [79C4] = 0 or 0 or 1250 or **it** or 0 | `0x03643A` ol_delay_word_update |
| `0x0CBC60` | ol_delay_word_value_2 | u16 | 1250 | same | [79C4] = 0 or 0 or **it** or 1250 or 0 | `0x03643A` ol_delay_word_update |
| `0x0CBC64` | ol_delay_word_exhaust_temp_over_count_limit | u16 | 0 | same | [79F0] >= **it** | `0x03643A` ol_delay_word_update |
| `0x0CBC66` | drive_off_enrich_run_passes | u16 | 0 | same | [67EC] >= **it** | `0x036AB2` drive_off_enrich_trigger_check |
| `0x0CBC68` | drive_off_enrich_hold_passes | u16 | 56 | same | [7A0E] >= **it** | `0x036AB2` drive_off_enrich_trigger_check |
| `0x0CBC6A` | post_start_enrich_passes | u16 | 188 | same | ([7A1C] + 1) >= **it**<br>[7A1C] >= **it**<br>[7A1C] = **it** or ([7A1C] + 1) | `0x036C48` post_start_count_and_limit<br>`0x036D14` post_start_step_down |
| `0x0CBC6C` | post_start_step_down_run_passes_limit | u16 | 11250 | same | [67EC] >= **it** | `0x036D14` post_start_step_down |
| `0x0CBC6E` | post_start_enrich_run_passes | u16 | 624 | same | [67EC] >= **it** | `0x036C48` post_start_count_and_limit |
| `0x0CBC70` | hot_coolant_enrichment_run_passes_limit | u16 | 1250 | same | [67EC] >= **it** | `0x036E86` hot_coolant_enrichment_calc |
| `0x0CBC72` | cylinder_balance_gate_run_passes_limit_low | u16 | 75 | same | [67EC] >= **it** | `0x037604` cylinder_balance_gate |
| `0x0CBC74` | cylinder_balance_gate_run_passes_limit_high | u16 | 7500 | same | [67EC] > **it** | `0x037604` cylinder_balance_gate |
| `0x0CBC76` | trip_trim_off_store_passes_since_copy_limit | u16 | 20 | same | [7AEC] >= **it** | `0x038076` trip_trim_off_store |
| `0x0CBC78` | trip_count_passes_since_copy_limit | u16 | 322 | same | [7AEC] >= **it** | `0x037FBA` trip_count_step |
| `0x0CBC7A` | idle_correction_permission_dead_run_passes_limit_1 | u16 | 0 | same | [67EC] >= **it** | `0x03817C` idle_correction_permission_dead |
| `0x0CBC7C` | idle_correction_permission_dead_run_passes_limit_2 | u16 | 0 | same | [67EC] >= **it** | `0x03817C` idle_correction_permission_dead |
| `0x0CBC84` | fuel_addend_never_on_fn382C2_cnt16_limit_1 | u16 | 0 | same | [7B3A] >= **it** | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CBC8A` | fuel_addend_never_on_fn382C2_cnt16_limit_2 | u16 | 0 | same | [7B3A] >= **it** | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CBC8C` | rear_o2_hold_count_limit | u16 | 0 | same | [7BB2] >= **it** | `0x039668` cl_hold_off_7BB0_writer |
| `0x0CBC8E` | cl_limit_flags_off_addend_on_passes_limit | u16 | 0 | same | [7C02] >= **it** | `0x039E6E` cl_limit_flags_off |
| `0x0CBC90` | overrun_tier_comparator_overrun_cut_count_limit | u16 | 625 | same | [7CAA] > **it** | `0x03AE6C` overrun_tier_comparator |
| `0x0CBC92` | overrun_tier_comparator_limit | u16 | 0 | same | **it** = 0<br>? >= **it**<br>[7C8C] = **it** or 13 or ? | `0x03AE6C` overrun_tier_comparator<br>`0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBC94` | overrun_count_run_passes_limit | u16 | 750 | same | [67EC] >= **it** | `0x03B3DA` overrun_count_writer |
| `0x0CBC96` | overrun_count_pedal_released_passes_limit | u16 | 0 | same | [7CAC] >= **it**<br>[7CAE] >= **it** | `0x03B3DA` overrun_count_writer |
| `0x0CBC98` | resume_rpm_threshold_with_adders_overrun_edge_passes_left_value | u16 | 31 | same | [7CB0] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CBC9A` | resume_rpm_threshold_with_adders_overrun_neutral_edge_passes_limit | u16 | 88 | same | [7CA8] >= **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CBC9C` | resume_rpm_threshold_with_adders_overrun_passes_since_pedal_limit | u16 | 188 | same | [7C82] >= **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CBC9E` | rpm_banded_count_threshold_ladder_limit | u16 | 13 | same | **it** >= 0<br>[7C8C] = 0 or **it** or ? | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBCC0` | rpm_banded_count_threshold_ladder_passes_since_gearbox_request_limit | u16 | 38 | same | [5E74] >= **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBD92` | rpm_banded_count_threshold_ladder_overrun_delay_other_base_value | u16 | 250 | same | [7C80] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBD94` | vapour_fuel_share_vapour_step_wait_limit | u16 | 201 | same | [7D74] >= **it** | `0x03CFDA` vapour_fuel_share_step |
| `0x0CBD96` | speed_signal_speed_suspect_count_limit | u16 | 125 | same | [7CC8] >= **it** | `0x03B810` speed_signal_check |
| `0x0CBD98` | speed_signal_speed_sample_passes_limit | u16 | 125 | same | [7CD6] >= **it** | `0x03B810` speed_signal_check |
| `0x0CBD9A` | parked_rev_limit_parked_rev_limit_count_a_limit | u16 | 469 | same | [7CCA] >= **it** | `0x03B8E6` parked_rev_limit_check |
| `0x0CBD9C` | parked_rev_limit_parked_rev_passes_limit | u16 | 1094 | same | [7CCC] >= **it** | `0x03B8E6` parked_rev_limit_check |
| `0x0CBD9E` | parked_rev_limit_parked_limit_timer_a_limit | u16 | 4688 | same | [7CCE] >= **it** | `0x03B8E6` parked_rev_limit_check |
| `0x0CBDA0` | parked_rev_limit_parked_limit_timer_b_limit | u16 | 4688 | same | [7CD0] >= **it** | `0x03B8E6` parked_rev_limit_check |
| `0x0CBDA2` | torque_cut_change_age_torque_cut_passes_limit | u16 | 65535 | same | [7D0E] >= **it** | `0x03C67A` torque_cut_change_age |
| `0x0CBDA4` | torque_cut_change_age_no_cut_hold_value | u16 | 1250 | same | [7D0C] = **it** | `0x03C67A` torque_cut_change_age |
| `0x0CBDA6` | ext_cut_hold_flag_torque_cut_message_age_limit | u16 | 250 | same | [7D1C] > **it** | `0x03C6F0` ext_cut_hold_flag |
| `0x0CBDA8` | misfire_count_reached_misfire_passes_this_turns_limit | u16 | 1000 | same | [9FA6] >= **it** | `0x03A230` misfire_count_reached_check |
| `0x0CBDAA` | misfire_count_reached_misfires_in_turns_limit | u16 | 18 | same | [9FAA] >= **it** | `0x03A230` misfire_count_reached_check |
| `0x0CBDAC` | misfire_count_reached_limit_1 | u16 | 65535 | same | ? > **it** | `0x03A230` misfire_count_reached_check |
| `0x0CBDAE` | misfire_count_reached_limit_2 | u16 | 0 | same | ? > **it** | `0x03A230` misfire_count_reached_check |
| `0x0CBDB0` | high_load_window_passes_in_limit | u16 | 18750 | same | [7C22] >= **it** | `0x03A4FE` narrow_window_flag_7C20 |
| `0x0CBDB2` | high_load_window_passes_out_limit | u16 | 0 | same | [7C24] >= **it** | `0x03A4FE` narrow_window_flag_7C20 |
| `0x0CBDB4` | get_fixed_injector_ticks_number | u32 | 30800 | same | returns **it**<br>argument r4 of 0x009E44: **it** | `0x03D634` get_fixed_injector_ticks<br>`0x03D640` injector_latency_fixed_start |
| `0x0CBF40` | cl_target_lambda_max_start | f32 | 1.05 | same | [7BDC] = **it**<br>[7BD8] = 0.95 or **it** or max(([7BD8] - 0.1), table 0AD348) or ?<br>[7BDC] = min(0.95, **it**) or min(**it**, **it**) or ? | `0x0399EE` cl_target_max_start<br>`0x039D1C` cl_target_upper_limit_choose |
| `0x0CC1CC` | at_gear4_ol_rpm_high | f32 | 5800 | same | 6100 or 3500 or 3500 or 3500 or 3500 or 3500 or 4300 or **it** > [6624] | `0x03643A` ol_delay_word_update |
| `0x0CC1D4` | at_gear5_ol_rpm_high | f32 | 4300 | same | 6100 or 3500 or 3500 or 3500 or 3500 or 3500 or **it** or 5800 > [6624] | `0x03643A` ol_delay_word_update |
| `0x0CC1DC` | ol_thin_air_pressure_low | f32 | 691.9 | same | **it** > [6898] | `0x03643A` ol_delay_word_update |
| `0x0CC1E0` | ol_thin_air_pressure_high | f32 | 699.9 | same | **it** > [6898] | `0x03643A` ol_delay_word_update |
| `0x0CC1E4` | ol_plate_limit_A_low | f32 | 90 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC1E8` | ol_plate_limit_A_high | f32 | 91 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC1EC` | ol_plate_limit_B_low | f32 | 90 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC1F0` | ol_plate_limit_B_high | f32 | 91 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC20C` | ol_delay_word_rpm_limit | f32 | 4800 | same | **it** > [6624] | `0x03643A` ol_delay_word_update |
| `0x0CC210` | exhaust_temp_no_ol_wait | f32 | 930 | same | **it** or 930 > [79A4]<br>(**it** - 0) or ((**it** or 930) - 0) > [79A4] | `0x03643A` ol_delay_word_update |
| `0x0CC214` | ol_delay_word_exhaust_temp_estimate_limit | f32 | 930 | same | 930 or **it** > [79A4]<br>(930 - 0) or ((930 or **it**) - 0) > [79A4] | `0x03643A` ol_delay_word_update |
| `0x0CC218` | ol_delay_word_exhaust_temp_estimate_margin | f32 | 0 | same | (930 - **it**) or ((930 or 930) - **it**) > [79A4] | `0x03643A` ol_delay_word_update |
| `0x0CC21C` | exhaust_hot_exhaust_temp_estimate_slow_limit_1 | f32 | 10000 | same | **it** > [79A8] | `0x03643A` ol_delay_word_update |
| `0x0CC220` | exhaust_hot_exhaust_temp_estimate_slow_limit_2 | f32 | 10000 | same | **it** > [79A8] | `0x03643A` ol_delay_word_update |
| `0x0CC224` | exhaust_temp_step_limit | f32 | 20 | same | [79AC] > ([79AC] + **it**)<br>\|[79AC] - [79AC]\| > **it**<br>([79AC] - **it**) > [79AC] | `0x036848` exhaust_temp_estimate_calc |
| `0x0CC228` | drive_off_enrich_rpm_max | f32 | 2000 | same | **it** > [6624] | `0x036AB2` drive_off_enrich_trigger_check |
| `0x0CC22C` | drive_off_enrich_speed_max | f32 | 0 | same | **it** > [65FC] | `0x036AB2` drive_off_enrich_trigger_check |
| `0x0CC230` | drive_off_enrich_step_down | f32 | 0.004 | same | [7A08] = max(([7A08] - **it**), 0)<br>returns table 0AC620 or max(([7A08] - **it**), 0) or ? | `0x036B48` drive_off_enrich_calc |
| `0x0CC234` | post_start_coolant_limit_A | f32 | 79 | same | **it** > [6350] | `0x036BF4` post_start_start_value |
| `0x0CC238` | post_start_intake_limit_A | f32 | 0 | same | **it** > [6364] | `0x036BF4` post_start_start_value |
| `0x0CC23C` | post_start_coolant_limit_B | f32 | 70 | same | **it** > [6350]<br>**it** > [6354] | `0x036BF4` post_start_start_value<br>`0x037604` cylinder_balance_gate |
| `0x0CC240` | post_start_intake_limit_B | f32 | 0 | same | **it** > [6364] | `0x036BF4` post_start_start_value |
| `0x0CC244` | post_start_enrich_A | f32 | 0.3 | same | [7A18] = **it** | `0x036BF4` post_start_start_value |
| `0x0CC248` | post_start_enrich_B | f32 | 0 | same | [7A18] = **it** | `0x036BF4` post_start_start_value |
| `0x0CC24C` | post_start_step_down_post_start_left_floor | f32 | 0.2 | same | [7A18] = max(([7A18] - 0.01), **it**)<br>returns max(([7A18] - 0.3), 0) or max(([7A18] - 0.01), **it**) or ? | `0x036D14` post_start_step_down |
| `0x0CC250` | post_start_step_down_post_start_left_step_down | f32 | 0.01 | same | [7A18] = max(([7A18] - **it**), 0.2)<br>[7A18] = max(([7A18] - **it**), 0)<br>returns max(([7A18] - 0.3), 0) or max(([7A18] - **it**), 0.2) or ? | `0x036D14` post_start_step_down |
| `0x0CC254` | post_start_enrich_step_A | f32 | 0.3 | same | [7A18] = max(([7A18] - **it**), 0)<br>returns max(([7A18] - **it**), 0) or max(([7A18] - 0.01), 0.2) or ? | `0x036D14` post_start_step_down |
| `0x0CC258` | post_start_enrich_max | f32 | 0.15 | same | [7A14] = min([7A18], **it**)<br>returns min([7A18], **it**) or ? | `0x036C48` post_start_count_and_limit |
| `0x0CC25C` | hot_enrichment_load_gate_coolant_limit | f32 | 119.5 | same | **it** > [6350] | `0x036F76` hot_enrichment_load_gate |
| `0x0CC260` | hot_enrichment_gates_hot_coolant_enrichment_cell_limit_low | f32 | 100 | same | **it** > [7A2C] | `0x03700A` hot_enrichment_gates |
| `0x0CC264` | hot_enrichment_gates_hot_coolant_enrichment_cell_limit_high | f32 | 101 | same | **it** > [7A2C] | `0x03700A` hot_enrichment_gates |
| `0x0CC268` | hot_enrichment_gates_hot_enrich_plate_limit | f32 | 8.96 | same | **it** > [7A30] | `0x03700A` hot_enrichment_gates |
| `0x0CC26C` | hot_enrichment_gates_hot_enrich_rpm_limit_1 | f32 | 0 | same | **it** > [7A34] | `0x03700A` hot_enrichment_gates |
| `0x0CC270` | hot_enrichment_gates_hot_enrich_rpm_limit_2 | f32 | 0 | same | **it** > [7A34] | `0x03700A` hot_enrichment_gates |
| `0x0CC274` | hot_coolant_enrichment_hot_coolant_enrichment_cell_limit_low | f32 | 102 | same | **it** > [7A2C] | `0x036E86` hot_coolant_enrichment_calc |
| `0x0CC278` | hot_coolant_enrichment_hot_coolant_enrichment_cell_limit_high | f32 | 105 | same | **it** > [7A2C] | `0x036E86` hot_coolant_enrichment_calc |
| `0x0CC27C` | hot_coolant_enrichment_hot_enrich_rpm_limit_low | f32 | 12000 | same | **it** > [7A34] | `0x036E86` hot_coolant_enrichment_calc |
| `0x0CC280` | hot_coolant_enrichment_hot_enrich_rpm_limit_high | f32 | 12800 | same | **it** > [7A34] | `0x036E86` hot_coolant_enrichment_calc |
| `0x0CC284` | hot_enrichment_start_value_hot_coolant_enrichment_value_1 | f32 | 0.1 | same | [7A20] = 0.1 or **it**<br>[7A38] = 0.1 or **it** | `0x036E60` hot_enrichment_start_value<br>`0x036E86` hot_coolant_enrichment_calc |
| `0x0CC288` | hot_enrichment_start_value_hot_coolant_enrichment_value_2 | f32 | 0.1 | same | [7A20] = **it** or 0.1<br>[7A38] = **it** or 0.1 | `0x036E60` hot_enrichment_start_value<br>`0x036E86` hot_coolant_enrichment_calc |
| `0x0CC28C` | hot_coolant_enrichment_hot_enrich_value_1 | f32 | 0.2 | same | [7A38] = 0.2 or **it** | `0x036E86` hot_coolant_enrichment_calc |
| `0x0CC290` | hot_coolant_enrichment_hot_enrich_value_2 | f32 | 0.2 | same | [7A38] = **it** or 0.2 | `0x036E86` hot_coolant_enrichment_calc |
| `0x0CC294` | vapour_fuel_taken_out_ceiling | f32 | 0.5 | same | [7A44] = min((([7D6C] * [7A48]) * 100), **it**)<br>returns 0x01CF52() or min((([7D6C] * [7A48]) * 100), **it**) | `0x0371E6` vapour_fuel_taken_out_update |
| `0x0CC298` | vapour_flow_lag_gain_load_cell_delta_limit_high | f32 | 0.05 | same | **it** > [63FC] | `0x037492` vapour_flow_lag_gain |
| `0x0CC29C` | vapour_flow_lag_gain_load_cell_delta_limit_low | f32 | -0.05 | same | **it** > [63FC] | `0x037492` vapour_flow_lag_gain |
| `0x0CC2A0` | vapour_flow_lag_gain_vapour_flow_lag_factor_value_1 | f32 | 0.25 | same | [7A58] = **it** or 0.25 or 0.5 or 0.25 | `0x037492` vapour_flow_lag_gain |
| `0x0CC2A4` | vapour_flow_lag_gain_vapour_flow_lag_factor_value_2 | f32 | 0.25 | same | [7A58] = 0.25 or **it** or 0.5 or 0.25 | `0x037492` vapour_flow_lag_gain |
| `0x0CC2A8` | vapour_flow_lag_gain_vapour_flow_lag_factor_value_3 | f32 | 0.5 | same | [7A58] = 0.25 or 0.25 or **it** or 0.25 | `0x037492` vapour_flow_lag_gain |
| `0x0CC2AC` | vapour_flow_lag_gain_vapour_flow_lag_factor_value_4 | f32 | 0.25 | same | [7A58] = 0.25 or 0.25 or 0.5 or **it** | `0x037492` vapour_flow_lag_gain |
| `0x0CC2B0` | vapour_drawn_sum_engine_off_seconds_keyon_limit | f32 | 720 | same | **it** > [8EAC] | `0x03740C` vapour_drawn_sum |
| `0x0CC2B4` | cylinder_balance_gate_throttle_limit | f32 | 6.3 | same | **it** > [62F8] | `0x037604` cylinder_balance_gate |
| `0x0CC2B8` | cylinder_balance_gate_rpm_limit | f32 | 300 | same | [6624] > **it** | `0x037604` cylinder_balance_gate |
| `0x0CC2BC` | cylinder_balance_gate_manifold_pressure_limit | f32 | 500 | same | **it** > [620C] | `0x037604` cylinder_balance_gate |
| `0x0CC2C0` | cylinder_balance_gate_idle_speed_target_final_limit | f32 | 100 | same | **it** > \|[895C] - [7AAC]\| | `0x037604` cylinder_balance_gate |
| `0x0CC2C4` | cylinder_balance_addend_front_o2_lambda_lag_limit | f32 | 0.75 | same | [6540] > **it** | `0x037710` cylinder_balance_addend |
| `0x0CC2C8` | cylinder_balance_addend_per_cyl_addend_cap_0_value | f32 | 1 | same | [7A88] = **it**<br>[7A8C] = **it**<br>[7A90] = **it** | `0x037710` cylinder_balance_addend |
| `0x0CC2CC` | cylinder_balance_addend_per_cyl_addend_cap_0_step_down | f32 | 0.025 | same | [7A88] = max(([7A78] - **it**), 0.2)<br>[7A8C] = max(([7A7C] - **it**), 0.2)<br>[7A90] = max(([7A80] - **it**), 0.2) | `0x037710` cylinder_balance_addend |
| `0x0CC2D0` | cylinder_balance_addend_per_cyl_addend_cap_0_floor | f32 | 0.2 | same | [7A88] = max(([7A78] - 0.025), **it**)<br>[7A8C] = max(([7A7C] - 0.025), **it**)<br>[7A90] = max(([7A80] - 0.025), **it**) | `0x037710` cylinder_balance_addend |
| `0x0CC2E4` | cylinder_balance_addend_margin | f32 | 0.4 | same | a cell = limit(min((? + **it**), ?), 0 to ?) | `0x037710` cylinder_balance_addend |
| `0x0CC2E8` | cylinder_balance_addend_per_cyl_addend_0_step_down_1 | f32 | 0.0035 | same | [7A78] = limit(max(([7A78] - **it**), 0), 0 to [7A88]) or ? | `0x037710` cylinder_balance_addend |
| `0x0CC2EC` | cylinder_balance_addend_per_cyl_addend_0_step_down_2 | f32 | 0.8 | same | [7A78] = limit(max(([7A78] - **it**), 0), 0 to [7A88]) or ? | `0x037710` cylinder_balance_addend |
| `0x0CC2F0` | injector_pair_factor_rpm_copy_limit | f32 | 10000 | same | **it** > [7AD4] | `0x037B74` injector_pair_factor_calc |
| `0x0CC2F4` | intake_heat_soak_blend_soak_blend_zero_factor_1 | f32 | 0 | same | [7AB8] = ((([31AC] * 0) + [31A4] * **it**) / 0)<br>returns ((([31AC] * 0) + [31A4] * **it**) / 0) | `0x037F00` intake_heat_soak_blend |
| `0x0CC2FC` | intake_heat_soak_blend_soak_blend_zero_factor_2 | f32 | 0 | same | [7AB8] = ((([31AC] * **it**) + [31A4] * 0) / 0)<br>returns ((([31AC] * **it**) + [31A4] * 0) / 0) | `0x037F00` intake_heat_soak_blend |
| `0x0CC300` | intake_heat_soak_blend_soak_blend_zero_divisor | f32 | 0 | same | [7AB8] = ((([31AC] * 0) + [31A4] * 0) / **it**)<br>returns ((([31AC] * 0) + [31A4] * 0) / **it**) | `0x037F00` intake_heat_soak_blend |
| `0x0CC304` | iat_ect_soak_filter_start_iat_soak_kept_unused_smoothing | f32 | 0 | same | [31A4] = smooth([6364], [6364], **it**) or [6364] or ?<br>[31A4] = smooth([6364], [31A4], **it**) | `0x037ABA` iat_ect_soak_filter_start<br>`0x037C52` iat_ect_soak_filter_task |
| `0x0CC308` | iat_ect_soak_filter_start_intake_air_temp_limit | f32 | 200 | same | **it** > [6364] | `0x037ABA` iat_ect_soak_filter_start |
| `0x0CC30C` | iat_ect_soak_filter_start_coolant_limit | f32 | -200 | same | **it** > [6350] | `0x037ABA` iat_ect_soak_filter_start |
| `0x0CC310` | iat_ect_soak_filter_start_coolant_soak_kept_unused_smoothing | f32 | 0 | same | [31AC] = smooth([6350], [6350], **it**) or [6350] or ?<br>[31AC] = smooth([6350], [31AC], **it**) | `0x037ABA` iat_ect_soak_filter_start<br>`0x037C52` iat_ect_soak_filter_task |
| `0x0CC314` | injector_factor_gate_airflow_limit_1 | f32 | 0 | same | [63C4] > **it** | `0x037DD2` injector_factor_gate_check |
| `0x0CC318` | injector_factor_gate_airflow_limit_2 | f32 | 0 | same | [63C4] > **it** | `0x037DD2` injector_factor_gate_check |
| `0x0CC31C` | injector_factor_gate_coolant_copy_fuel_limit_low | f32 | 118 | same | **it** > [7AD8] | `0x037DD2` injector_factor_gate_check |
| `0x0CC320` | injector_factor_gate_coolant_copy_fuel_limit_high | f32 | 119 | same | **it** > [7AD8] | `0x037DD2` injector_factor_gate_check |
| `0x0CC324` | injector_factor_gate_speed_limit_1 | f32 | 0 | same | [65FC] > **it** | `0x037DD2` injector_factor_gate_check |
| `0x0CC328` | injector_factor_gate_speed_limit_2 | f32 | 0 | same | [65FC] > **it** | `0x037DD2` injector_factor_gate_check |
| `0x0CC32C` | injector_factor_7AC0_step_up | f32 | 0 | same | [7AC0] = min(([7AC0] + **it**), 1) | `0x037E70` injector_factor_part_b_step |
| `0x0CC330` | injector_factor_7AC0_step_down | f32 | 0 | same | [7AC0] = max(([7AC0] - **it**), 0) | `0x037E70` injector_factor_part_b_step |
| `0x0CC334` | trip_trim_off_store_limit_low | f32 | 0.0005 | same | 0 > **it**<br>[31B4] = min((**it** + [31B4]), [7AE8]) or ? | `0x038076` trip_trim_off_store |
| `0x0CC338` | trip_learning_reset_kept_never_changed_value | f32 | 0 | same | [31B4] = **it** | `0x037F94` trip_learning_reset |
| `0x0CC33C` | neutral_fuel_target_value_1 | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC340` | neutral_fuel_target_value_2 | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC344` | neutral_fuel_target_value_3 | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC348` | neutral_fuel_target_value_4 | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC34C` | trip_count_speed_limit | f32 | 50 | same | **it** > [65FC] | `0x037FBA` trip_count_step |
| `0x0CC350` | idle_correction_permission_dead_rpm_margin | f32 | 0 | same | [6624] > ([895C] - **it**)<br>([895C] + **it**) > [6624] | `0x03817C` idle_correction_permission_dead |
| `0x0CC354` | idle_correction_dead_coolant_A | f32 | 118 | same | **it** > [6354] | `0x03817C` idle_correction_permission_dead |
| `0x0CC358` | idle_correction_dead_coolant_B | f32 | 119 | same | **it** > [6354] | `0x03817C` idle_correction_permission_dead |
| `0x0CC35C` | idle_correction_permission_dead_cold_start_retard_limit | f32 | 0 | same | **it** > [7FBC] | `0x03817C` idle_correction_permission_dead |
| `0x0CC360` | idle_correction_permission_dead_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x03817C` idle_correction_permission_dead |
| `0x0CC364` | idle_correction_permission_dead_fn382C2_ofs_step_down | f32 | 0 | same | [7AF8] = ([895C] - **it**) | `0x03817C` idle_correction_permission_dead |
| `0x0CC368` | fuel_addend_never_on_idle_map_correction_limit_1 | f32 | 0 | same | [89C4] > **it** | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC36C` | fuel_addend_never_on_dual_acc_a_limited_factor | f32 | 0 | same | [7B10] = limit(([7B14] + ([7B08] + [7B0C]) * **it**), -1 to 1) or ? | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC370` | fuel_addend_never_on_fn382C2_acc_b_limit | f32 | 0 | same | **it** > [7B24] | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC374` | fuel_addend_never_on_idle_map_correction_limit_2 | f32 | 0 | same | **it** > [89C4] | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC378` | fuel_addend_never_on_dual_acc_b_limited_factor | f32 | 0 | same | [7B20] = limit(([7B24] + ([7B18] + [7B1C]) * **it**), -1 to 1) or ? | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC37C` | fuel_addend_never_on_fn382C2_step_up | f32 | 0 | same | [7B34] = min((min([7B34], table 0AC698) + **it**), 1) or ?<br>returns min((min([7B34], table 0AC698) + **it**), 1) or ? | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC380` | fuel_addend_never_on_fn382C2_x_out_limit | f32 | 0 | same | [7AF4] > **it**<br>-**it** > [7AF4] | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC384` | fuel_addend_never_on_fn382C2_x_out_number_1 | f32 | 0 | same | ([7AF4] - (0 or **it**))<br>max(([7AF4] - 0) or ([7AF4] - (0 or **it**)), 0) | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC388` | fuel_addend_never_on_fn382C2_x_out_step_down_1 | f32 | 0 | same | [7AF4] = max(([7AF4] - **it**), 0) or ? | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC38C` | fuel_addend_never_on_fn382C2_x_out_number_2 | f32 | 0 | same | ([7AF4] + (0 or **it**))<br>min(([7AF4] + 0) or ([7AF4] + (0 or **it**)), 0) | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC390` | fuel_addend_never_on_fn382C2_x_out_step_up_1 | f32 | 0 | same | [7AF4] = min(([7AF4] + **it**), 0) or ? | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC394` | fuel_addend_never_on_fn382C2_x_out_number_3 | f32 | 0 | same | ([7AF4] - (0 or **it**))<br>max(([7AF4] - 0) or ([7AF4] - (0 or **it**)), 0) | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC398` | fuel_addend_never_on_fn382C2_x_out_step_down_2 | f32 | 0 | same | [7AF4] = max(([7AF4] - **it**), 0) or ? | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC39C` | fuel_addend_never_on_fn382C2_x_out_number_4 | f32 | 0 | same | ([7AF4] + (0 or **it**))<br>min(([7AF4] + 0) or ([7AF4] + (0 or **it**)), 0) | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC3A0` | fuel_addend_never_on_fn382C2_x_out_step_up_2 | f32 | 0 | same | [7AF4] = min(([7AF4] + **it**), 0) or ? | `0x0382C2` fuel_addend_never_on_calc |
| `0x0CC3A4` | idle_balance_fuel_gate_rpm_limit | f32 | 900 | same | **it** > [6624] | `0x038940` idle_balance_fuel_gate |
| `0x0CC3A8` | idle_balance_fuel_gate_idle_speed_target_final_limit | f32 | 100 | same | **it** > \|[895C] - [6624]\| | `0x038940` idle_balance_fuel_gate |
| `0x0CC3AC` | idle_balance_fuel_gate_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x038940` idle_balance_fuel_gate |
| `0x0CC3B0` | idle_balance_fuel_step | f32 | 0.001 | same | [7B54] = min(min([7B58], [7B5C]), **it**)<br>[7B5C] = **it**<br>returns min(min([7B58], [7B5C]), **it**) | `0x0389C4` idle_balance_fuel_pick<br>`0x038D16` idle_balance_start |
| `0x0CC3B4` | idle_balance_fuel_gate_load_limit | f32 | 0.5 | same | **it** > [63F8] | `0x038940` idle_balance_fuel_gate |
| `0x0CC3B8` | idle_balance_fuel_pick_limit | f32 | 0.2 | same | \|? - ?\| > **it** | `0x0389C4` idle_balance_fuel_pick |
| `0x0CC3BC` | idle_balance_fuel_pick_idle_balance_step_a_value | f32 | -0.03 | same | [7B58] = \|(**it** - ?) - 0\|<br>[31BC] = limit(([31BC] + -[7B54]), **it** to 0.03) or ? | `0x0389C4` idle_balance_fuel_pick<br>`0x038BD2` idle_balance_fuel_trims |
| `0x0CC3C0` | idle_balance_fuel_pick_idle_balance_step_b_value | f32 | 0.03 | same | [7B5C] = \|(**it** - ?) - 0\|<br>[31BC] = limit(([31BC] + -[7B54]), -0.03 to **it**) or ? | `0x0389C4` idle_balance_fuel_pick<br>`0x038BD2` idle_balance_fuel_trims |
| `0x0CC3C4` | block_7B7C_limit_3600 | f32 | 3600 | same | **it** > ? | `0x038E64` tumble_valve_fuel_hold |
| `0x0CC3C8` | tumble_open_bits_with_gap_tumble_valve_1_open_pct_limit_1 | f32 | 9.5 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` tumble_open_bits_with_gap |
| `0x0CC3CC` | tumble_open_bits_with_gap_tumble_valve_1_open_pct_limit_2 | f32 | 10 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` tumble_open_bits_with_gap |
| `0x0CC3D0` | tumble_open_bits_with_gap_tumble_valve_1_open_pct_limit_3 | f32 | 79.5 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` tumble_open_bits_with_gap |
| `0x0CC3D4` | tumble_open_bits_with_gap_tumble_valve_1_open_pct_limit_4 | f32 | 80 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` tumble_open_bits_with_gap |
| `0x0CC3D8` | tumble_open_bits_with_gap_tumble_valve_1_open_pct_limit_5 | f32 | 79.5 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` tumble_open_bits_with_gap |
| `0x0CC3DC` | tumble_open_bits_with_gap_tumble_valve_1_open_pct_limit_6 | f32 | 80 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` tumble_open_bits_with_gap |
| `0x0CC3E0` | tumble_valve_fuel_hold_blk7B7C_mult_M_factor_1 | f32 | 0 | same | [7B98] = ((1 + ([73E8] + -1) * **it**) * (1 + ([7400] + -1) * 0)) | `0x038E64` tumble_valve_fuel_hold |
| `0x0CC3E4` | tumble_valve_fuel_hold_blk7B7C_mult_M_factor_2 | f32 | 0 | same | [7B98] = ((1 + ([73E8] + -1) * 0) * (1 + ([7400] + -1) * **it**)) | `0x038E64` tumble_valve_fuel_hold |
| `0x0CC3E8` | rich_target_part_max | f32 | 0.03 | same | [7BAC] = limit(((1 / (([77DC] + [77D8]) + 1)) + -1), 0 to **it**) | `0x03961C` rich_target_part_from_trims |
| `0x0CC3EC` | rich_target_part_rich_target_part_raw_ceiling | f32 | 0 | same | [7BAC] = limit(((1 / (1 - [7800])) + -1), 0 to **it**) or ? | `0x03952C` rich_target_part_calc |
| `0x0CC3F0` | rich_target_part_number | f32 | 0 | same | limit(?, 0 to 0 or **it**) | `0x03952C` rich_target_part_calc |
| `0x0CC3F4` | rear_o2_hold_rich_target_part_limit | f32 | 0 | same | **it** > [7BA8] | `0x039668` cl_hold_off_7BB0_writer |
| `0x0CC3F8` | rear_o2_hold_volts_limit_high | f32 | 1 | same | [7BB4] > **it** | `0x039668` cl_hold_off_7BB0_writer |
| `0x0CC3FC` | small_pulse_factor_F_rpm_limit | f32 | 4000 | same | **it** > [6624] | `0x0397AC` small_pulse_factor_F |
| `0x0CC404` | post_cut_fuel_rear_o2_volts_limit | f32 | 0.25 | same | **it** > [43FC] | `0x03988E` post_cut_fuel_calc |
| `0x0CC408` | post_cut_fuel_front_o2_lambda_atm_comp_limit | f32 | 1 | same | **it** > [653C] | `0x03988E` post_cut_fuel_calc |
| `0x0CC40C` | post_cut_fuel_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x03988E` post_cut_fuel_calc |
| `0x0CC420` | plate_window_by_air_throttle_limit | f32 | 100 | same | [62F8] > **it** | `0x0399FE` plate_window_by_air_update |
| `0x0CC424` | plate_window_by_air_pedal_percent_change_2_limit | f32 | 0.25 | same | **it** > \|[64E0] - 0\|<br>(**it** + 0.25) > \|[64E0] - 0\| | `0x0399FE` plate_window_by_air_update |
| `0x0CC428` | plate_window_by_air_pedal_percent_change_2_margin | f32 | 0.25 | same | (0.25 + **it**) > \|[64E0] - 0\| | `0x0399FE` plate_window_by_air_update |
| `0x0CC42C` | plate_window_by_air_rpm_limit_1 | f32 | 0 | same | **it** > [6624] | `0x0399FE` plate_window_by_air_update |
| `0x0CC430` | plate_window_by_air_rpm_limit_2 | f32 | 10 | same | [6624] > **it** | `0x0399FE` plate_window_by_air_update |
| `0x0CC434` | plate_window_by_air_rpm_limit_3 | f32 | 1700 | same | **it** > [6624] | `0x0399FE` plate_window_by_air_update |
| `0x0CC438` | plate_window_by_air_rpm_limit_4 | f32 | 4400 | same | [6624] > **it** | `0x0399FE` plate_window_by_air_update |
| `0x0CC43C` | plate_window_by_air_load_limit_low | f32 | 1.2 | same | **it** > [63F8] | `0x0399FE` plate_window_by_air_update |
| `0x0CC440` | plate_window_by_air_load_limit_high | f32 | 2.8 | same | [63F8] > **it** | `0x0399FE` plate_window_by_air_update |
| `0x0CC444` | plate_window_by_air_ol_enrichment_limit | f32 | 1 | same | [798C] > **it** | `0x0399FE` plate_window_by_air_update |
| `0x0CC448` | plate_window_by_air_coolant_limit | f32 | 78 | same | **it** > [6350] | `0x0399FE` plate_window_by_air_update |
| `0x0CC44C` | cl_target_upper_limit_choose_cl_target_max_now_limit | f32 | 0.98 | same | **it** > [7BD8] | `0x039D1C` cl_target_upper_limit_choose |
| `0x0CC450` | cl_target_upper_limit_choose_cl_target_max_now_value | f32 | 0.95 | same | [7BD8] = **it** or 1.05 or max(([7BD8] - 0.1), table 0AD348) or ?<br>[7BDC] = min(**it**, 1.05) or min(1.05, 1.05) or ?<br>returns min(**it**, 1.05) or min(1.05, 1.05) or ? | `0x039D1C` cl_target_upper_limit_choose |
| `0x0CC454` | cl_target_upper_limit_choose_cl_target_max_now_step_down | f32 | 0.1 | same | [7BD8] = 0.95 or 1.05 or max(([7BD8] - **it**), table 0AD348) or ? | `0x039D1C` cl_target_upper_limit_choose |
| `0x0CC458` | cl_target_upper_limit_choose_cl_target_max_now_step_up | f32 | 0.0005 | same | ([7BD8] + **it**) | `0x039D1C` cl_target_upper_limit_choose |
| `0x0CC45C` | air_pump_fuel_step_up | f32 | 0.03 | same | ([7BE4] + **it**)<br>min(([7BE4] + **it**), [7BE8]) | `0x039F42` air_pump_fuel_calc |
| `0x0CC460` | air_pump_fuel_step_down_1 | f32 | 0.02 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_calc |
| `0x0CC464` | air_pump_fuel_step_down_2 | f32 | 0 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_calc |
| `0x0CC468` | air_pump_fuel_step_down_3 | f32 | 0.03 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_calc |
| `0x0CC46C` | air_pump_fuel_step_down_4 | f32 | 0 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_calc |
| `0x0CC470` | air_pump_fuel_number | f32 | 0 | same | max(([7BE4] - 0), **it**) | `0x039F42` air_pump_fuel_calc |
| `0x0CC474` | air_pump_fuel_step_down_5 | f32 | 0 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_calc |
| `0x0CC478` | air_pump_fuel_step_down_6 | f32 | 0.3 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_calc |
| `0x0CC47C` | cl_limit_flags_off_air_pump_fuel_limit | f32 | 100 | same | **it** > [7BE4] | `0x039E6E` cl_limit_flags_off |
| `0x0CC480` | cl_limit_flags_off_front_o2_lambda_atm_comp_limit_1 | f32 | 0 | same | **it** > [653C] | `0x039E6E` cl_limit_flags_off |
| `0x0CC484` | cl_limit_flags_off_airflow_limit | f32 | 0 | same | **it** > [63C4] | `0x039E6E` cl_limit_flags_off |
| `0x0CC488` | cl_limit_flags_off_front_o2_lambda_atm_comp_limit_2 | f32 | 0 | same | **it** > [653C] | `0x039E6E` cl_limit_flags_off |
| `0x0CC48C` | air_pump_fuel_limit_low | f32 | 0 | same | **it** > [7BE4] | `0x039F42` air_pump_fuel_calc |
| `0x0CC490` | air_pump_fuel_floor | f32 | 0 | same | [7BE4] = limit(0x03A196(), **it** to 0) or ?<br>returns limit(0x03A196(), **it** to 0) or ? | `0x039F42` air_pump_fuel_calc |
| `0x0CC494` | air_pump_fuel_ceiling | f32 | 0 | same | [7BE4] = limit(0x03A196(), 0 to **it**) or ?<br>returns limit(0x03A196(), 0 to **it**) or ? | `0x039F42` air_pump_fuel_calc |
| `0x0CC4AC` | tipin_factor_tipin_factor_d_state_step_down | f32 | 0.096 | same | [7C34] = max(([7C34] - **it**), 1) or table 0AD3C4 or [7C34] | `0x03A8C8` tipin_factor_step |
| `0x0CC4B0` | resume_rpm_threshold_with_adders_overrun_resume_rpm_adders_value | f32 | 300 | same | [7C7C] = (((((**it** + 0) + 1100) + 1000) + 600) + 0) or ? | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4B4` | resume_rpm_threshold_with_adders_speed_limit | f32 | 17 | same | **it** > [65FC] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4B8` | resume_rpm_threshold_with_adders_overrun_resume_rpm_adders_step_up_1 | f32 | 1100 | same | [7C7C] = (((((300 + 0) + **it**) + 1000) + 600) + 0) or ? | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4BC` | resume_rpm_threshold_with_adders_rpm_change_limit_low | f32 | -50 | same | **it** > [6634] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4C0` | resume_rpm_threshold_with_adders_overrun_resume_rpm_adders_step_up_2 | f32 | 1000 | same | [7C7C] = (((((300 + 0) + 1100) + **it**) + 600) + 0) or ? | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4C4` | resume_rpm_threshold_with_adders_overrun_resume_rpm_adders_step_up_3 | f32 | 0 | same | [7C7C] = (((((300 + 0) + 1100) + 1000) + 600) + **it**) or ? | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4C8` | resume_rpm_threshold_with_adders_overrun_resume_rpm_adders_step_up_4 | f32 | 600 | same | [7C7C] = (((((300 + 0) + 1100) + 1000) + **it**) + 0) or ? | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4CC` | resume_rpm_threshold_with_adders_rpm_change_limit_high | f32 | 15 | same | **it** > [6634] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4D0` | resume_rpm_threshold_with_adders_limit | f32 | 10000 | same | **it** > [6624] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4D4` | resume_rpm_threshold_with_adders_overrun_resume_band_latch_value_1 | f32 | 200 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4D8` | resume_rpm_threshold_with_adders_overrun_resume_band_latch_value_2 | f32 | 1000 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4DC` | resume_rpm_threshold_with_adders_overrun_resume_band_latch_value_3 | f32 | 200 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4E0` | resume_rpm_threshold_with_adders_overrun_resume_band_latch_value_4 | f32 | 1000 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4E4` | resume_rpm_threshold_with_adders_overrun_resume_band_adders_value | f32 | 100 | same | [7C74] = ((**it** + 0) + 1000) or (**it** + 0) or ? | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4E8` | resume_rpm_threshold_with_adders_overrun_resume_band_adders_step_up | f32 | 1000 | same | [7C74] = ((100 + 0) + **it**) or (100 + 0) or ? | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4F8` | rpm_banded_count_threshold_ladder_speed_limit | f32 | 500 | same | **it** > [65FC] | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CC4FC` | rpm_banded_count_threshold_ladder_coolant_limit | f32 | 40 | same | **it** > [6350] | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CC51C` | speed_limit_high | f32 | 510 | same | 510 or **it** > [65FC] | `0x03BB6C` speed_limit_check |
| `0x0CC524` | speed_limit_low | f32 | 505 | same | 505 or **it** > [65FC] | `0x03BB6C` speed_limit_check |
| `0x0CC52C` | speed_limit_manifold_pressure_limit | f32 | 1260 | same | **it** > [620C] | `0x03BB6C` speed_limit_check |
| `0x0CC530` | speed_limit_rpm_limit | f32 | 10000 | same | **it** > [6624] | `0x03BB6C` speed_limit_check |
| `0x0CC534` | boost_cut_release_gap | f32 | 168 | same | hysteresis([620C], [7CEC], **it**) = 1<br>[7CF0] = ? | `0x03BD38` boost_limit_fuel_cut |
| `0x0CC538` | gearbox_cut_amount_gearbox_torque_cut_pct_limit | f32 | 20 | same | **it** > [5E64] | `0x03C82E` gearbox_cut_amount |
| `0x0CC53C` | fuel_ratio_lags_fuel_ratio_lag_fast_smoothing | f32 | 0.125 | same | [7D5C] = smooth([7D58], [7D5C], **it**) | `0x03D0B8` fuel_ratio_lags |
| `0x0CC540` | fuel_ratio_lags_fuel_ratio_lag_60_smoothing | f32 | 0.015625 | same | [7D60] = smooth([7D58], [7D60], **it**) | `0x03D0B8` fuel_ratio_lags |
| `0x0CC544` | fuel_ratio_lags_fuel_ratio_lag_64_smoothing | f32 | 0.015625 | same | [7D64] = smooth([7D58], [7D64], **it**) | `0x03D0B8` fuel_ratio_lags |
| `0x0CC548` | vapour_fuel_share_learn_post_start_target_term_limit | f32 | 1 | same | [7A14] > **it** | `0x03CD4A` vapour_fuel_share_learn |
| `0x0CC54C` | vapour_fuel_share_step_fuel_ratio_lag_64_limit_high | f32 | 1.05 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03D23A` vapour_fuel_share_step_step |
| `0x0CC550` | vapour_fuel_share_step_fuel_ratio_lag_64_limit_low | f32 | 0.95 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03D23A` vapour_fuel_share_step_step |
| `0x0CC554` | vapour_fuel_share_step_fn_out_step_down | f32 | 0.000244 | same | returns max(([7D68] - **it**), 0) or min(([7D68] + [7D70]), 0.25) or ? | `0x03D23A` vapour_fuel_share_step_step |
| `0x0CC558` | vapour_fuel_share_fuel_ratio_lag_64_limit_high | f32 | 1.05 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03CFDA` vapour_fuel_share_step |
| `0x0CC55C` | vapour_fuel_share_fuel_ratio_lag_64_limit_low | f32 | 0.95 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03CFDA` vapour_fuel_share_step |
| `0x0CC560` | vapour_fuel_share_step_down | f32 | 0.000244 | same | [7D6C] = max(([7D6C] - **it**), 0)<br>returns 0x029BA4() or max(([7D6C] - **it**), 0) or ? | `0x03CFDA` vapour_fuel_share_step |
| `0x0CC564` | vapour_fuel_share_step_up | f32 | 0.000488 | same | [7D6C] = min(([7D6C] + **it**), 0.25) | `0x03CFDA` vapour_fuel_share_step |
| `0x0CC568` | fuel_ratio_up_vapour_share_up_value | f32 | 0.0002441 | same | [7D70] = **it** | `0x03D21A` fuel_ratio_up_step |
| `0x0CC56C` | injector_ratio_block_start_vapour_share_up_value | f32 | 0.000488 | same | [7D70] = **it** | `0x03CD00` injector_ratio_block_start |
| `0x0CC570` | speedo_check_load_min | f32 | 0.46 | same | **it** > [63F8] | `0x03B810` speed_signal_check |
| `0x0CC574` | speedo_check_rpm_A | f32 | 1000 | same | **it** > [6624] | `0x03B810` speed_signal_check |
| `0x0CC578` | speedo_check_rpm_B | f32 | 2000 | same | **it** > [6624] | `0x03B810` speed_signal_check |
| `0x0CC57C` | speed_signal_rpm_limit | f32 | 1500 | same | **it** > [6624] | `0x03B810` speed_signal_check |
| `0x0CC580` | speed_signal_rev_limit_rpm_copy_limit | f32 | 2000 | same | **it** > \|[7CC0] - [6624]\| | `0x03B810` speed_signal_check |
| `0x0CC584` | speed_signal_rev_limit_speed_copy_limit | f32 | 50 | same | **it** > ([7CC4] - [65FC]) | `0x03B810` speed_signal_check |
| `0x0CC588` | parked_rev_limit_rpm_limit_1 | f32 | 5600 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC58C` | parked_rev_limit_rpm_limit_2 | f32 | 5100 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC590` | parked_rev_limit_rpm_limit_3 | f32 | 4000 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC594` | parked_rev_limit_rpm_limit_4 | f32 | 3500 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC598` | parked_rev_limit_rpm_limit_5 | f32 | 2600 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC59C` | parked_rev_limit_rpm_limit_6 | f32 | 1900 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC5A0` | parked_rev_limit_rpm_limit_7 | f32 | 2600 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC5A4` | parked_rev_limit_rpm_limit_8 | f32 | 1900 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC5A8` | parked_rev_limit_rpm_limit_9 | f32 | 1250 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC5AC` | parked_rev_limit_rpm_limit_10 | f32 | 1500 | same | **it** > [6624] | `0x03B8E6` parked_rev_limit_check |
| `0x0CC5B0` | torque_cut_choose_torque_cap_percent_limit_1 | f32 | 0 | same | [7D04] > **it**<br>[7D04] > (**it** + 5) | `0x03C440` torque_cut_choose |
| `0x0CC5B4` | torque_cut_choose_torque_cap_percent_limit_2 | f32 | 0 | same | [7D04] > **it**<br>[7D04] > (**it** + 5) | `0x03C440` torque_cut_choose |
| `0x0CC5B8` | torque_cut_choose_torque_cap_percent_limit_3 | f32 | 0 | same | [7D04] > **it**<br>[7D04] > (**it** + 5) | `0x03C440` torque_cut_choose |
| `0x0CC5BC` | torque_cut_choose_torque_cap_percent_margin | f32 | 5 | same | [7D04] > (0 + **it**)<br>[7D04] > (0 + **it**)<br>[7D04] > (0 + **it**) | `0x03C440` torque_cut_choose |
| `0x0CC5C0` | throttle_fault_cuts_rpm_limit_high | f32 | 3000 | same | **it** > [6624]<br>(**it** - 500) > [6624] | `0x03BE70` throttle_fault_cuts_check |
| `0x0CC5C4` | throttle_fault_cuts_rpm_margin_high | f32 | 500 | same | (3000 - **it**) > [6624] | `0x03BE70` throttle_fault_cuts_check |
| `0x0CC5C8` | throttle_fault_cuts_throttle_plate_angle_limit | f32 | 22.75 | same | **it** > [62DC] | `0x03BE70` throttle_fault_cuts_check |
| `0x0CC5CC` | throttle_fault_cuts_rpm_limit_low | f32 | 1000 | same | **it** > [6624]<br>(**it** - 200) > [6624] | `0x03BE70` throttle_fault_cuts_check |
| `0x0CC5D0` | throttle_fault_cuts_rpm_margin_low | f32 | 200 | same | (1000 - **it**) > [6624] | `0x03BE70` throttle_fault_cuts_check |
| `0x0CC5D4` | throttle_fault_zone_rpm_limit_1 | f32 | 1000 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5D8` | throttle_fault_zone_rpm_limit_2 | f32 | 1800 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5DC` | throttle_fault_zone_rpm_limit_3 | f32 | 5000 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5E0` | throttle_fault_zone_rpm_margin | f32 | 100 | same | (1000 - **it**) > [6624]<br>(1800 - **it**) > [6624]<br>(5000 - **it**) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5E4` | throttle_fault_zone_pedal_limit_low | f32 | 34.5 | same | **it** > [64D8]<br>(**it** - 13.8) > [64D8] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5E8` | throttle_fault_zone_pedal_limit_high | f32 | 69 | same | **it** > [64D8]<br>(**it** - 13.8) > [64D8] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5EC` | throttle_fault_zone_pedal_margin | f32 | 13.8 | same | (34.5 - **it**) > [64D8]<br>(69 - **it**) > [64D8] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5F4` | misfire_count_reached_limit_3 | f32 | -0.09 | same | ? > **it** | `0x03A230` misfire_count_reached_check |
| `0x0CC5F8` | misfire_count_reached_ctl7904_centre_rec_limit | f32 | -0.009 | same | [318C] > **it** | `0x03A230` misfire_count_reached_check |
| `0x0CC5FC` | cyl_term_event_count_air_pump_fuel_limit | f32 | 1 | same | [7BE4] > **it** | `0x03A350` cyl_term_event_count |
| `0x0CC600` | cyl_term_event_count_post_start_target_term_limit | f32 | 1 | same | [7A14] > **it** | `0x03A350` cyl_term_event_count |
| `0x0CC604` | cyl_term_event_count_limit | f32 | 1 | same | ? > **it** | `0x03A350` cyl_term_event_count |
| `0x0CC608` | high_load_term_high_load_term_off_step_up | f32 | 0 | same | [7C1C] = min(([7C1C] + **it**), 0)<br>returns 0x03A4FE() or min(([7C1C] + **it**), 0) or ? | `0x03A4A8` high_load_term_calc |
| `0x0CC60C` | high_load_term_high_load_term_off_step_down | f32 | 0 | same | [7C1C] = max(([7C1C] - **it**), 0) | `0x03A4A8` high_load_term_calc |
| `0x0CC610` | high_load_term_high_load_term_off_ceiling | f32 | 0 | same | [7C1C] = min(([7C1C] + 0), **it**)<br>returns 0x03A4FE() or min(([7C1C] + 0), **it**) or ? | `0x03A4A8` high_load_term_calc |
| `0x0CC614` | high_load_limit_low | f32 | 4.9 | same | **it** > [63F8] | `0x03A4FE` narrow_window_flag_7C20 |
| `0x0CC618` | high_load_limit_high | f32 | 5 | same | **it** > [63F8] | `0x03A4FE` narrow_window_flag_7C20 |
| `0x0CC61C` | high_load_speed_limit_low | f32 | 300 | same | **it** > [65FC] | `0x03A4FE` narrow_window_flag_7C20 |
| `0x0CC620` | high_load_speed_limit_high | f32 | 301 | same | **it** > [65FC] | `0x03A4FE` narrow_window_flag_7C20 |
| `0x0D2970` | no_spark_count_limit_no_spark_counts_allowed_value_1 | u8 | 0 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit |
| `0x0D2971` | no_spark_count_limit_no_spark_counts_allowed_value_2 | u8 | 4 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit |
| `0x0D2972` | no_spark_count_limit_no_spark_counts_allowed_value_3 | u8 | 3 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit |
| `0x0D2973` | no_spark_count_limit_no_spark_counts_allowed_value_4 | u8 | 0 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit |
| `0x0D2974` | ignition_timing_sum_and_clamp_chain2_window_counter_value | u8 | 10 | same | [7F01] = **it** | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2975` | ignition_timing_sum_and_clamp_steering_timing_passes_left_value | u8 | 0 | same | [7F02] = **it** | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2976` | ignition_timing_sum_and_clamp_limit | u8 | 90 | same | **it** = 90 | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2977` | press_timing_cap_trigger_dead_press_cap_step_passes_limit_high | u8 | 50 | same | [7F00] >= **it** | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2978` | press_timing_cap_trigger_dead_press_cap_step_passes_limit_low | u8 | 3 | same | [7F00] >= **it** | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2979` | logged_timing_bounds_cut_passes_for_timing_limit | u8 | 0 | same | [7EE8] >= **it** | `0x03F00C` logged_timing_bounds |
| `0x0D297A` | logged_timing_bounds_passes_since_fuel_cut_began_limit | u8 | 125 | same | [7EE9] >= **it** | `0x03F00C` logged_timing_bounds |
| `0x0D299B` | knock_probe_mode_select_limit_1 | u8 | 0 | same | **it** = 0 | `0x03606C` ol_enrichment_update |
| `0x0D29AA` | spark_off_after_key_off_coils_off_count_limit | u16 | 16 | same | [7E8E] >= **it** | `0x03EB8C` spark_off_after_key_off |
| `0x0D29AC` |  | u16 | 50 | same | [7EFC] >= **it** | `0x03F00C` logged_timing_bounds |
| `0x0D29AE` | timing_cap_automatic_count_unused | u16 | 38 | same | [5E74] >= **it** | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D29B0` | clutch_lift_retard_passes_100 | u16 | 100 | same | [7EFE] > **it** | `0x03EF58` clutch_lift_pull_trigger |
| `0x0D29B2` | after_start_timing_fade_passes_38 | u16 | 38 | same | [67EC] >= **it** | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D29F4` | spark_mode_choose_coolant_limit | f32 | 119 | same | **it** > [6350] | `0x03E8DC` spark_mode_choose |
| `0x0D29F8` | no_spark_count_limit_coolant_limit_1 | f32 | -25 | same | **it** > [6350] | `0x03E9C8` no_spark_count_limit |
| `0x0D29FC` | no_spark_count_limit_coolant_limit_2 | f32 | -15 | same | **it** > [6350] | `0x03E9C8` no_spark_count_limit |
| `0x0D2A00` | no_spark_count_limit_coolant_limit_3 | f32 | -3 | same | **it** > [6350] | `0x03E9C8` no_spark_count_limit |
| `0x0D2A04` | last_start_ok_idle_speed_target_final_margin | f32 | 300 | same | ([895C] - **it**) > [6624] | `0x03EA0C` last_start_ok_check |
| `0x0D2A08` |  | f32 | 2000 | same | **it** > [6624] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A0C` | cal_Map_Switching_Requested_Torque_Ratio_Threshold | f32 | 0.879806 | same | **it** > [62F8] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A10` | cal_Map_Switching_MAF_Load_Threshold | f32 | 2 | same | **it** > [65FC] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A14` | cal_Map_Switching_Vehicle_Speed_Low_Threshold | f32 | 550 | same | **it** > [6624] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A18` | cal_Map_Switching_Vehicle_Speed_High_Threshold | f32 | 1300 | same | **it** > [6624] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A1C` | cal_Map_Switching_IAT_Threshold | f32 | 80 | same | **it** > [6350] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A20` | ignition_timing_sum_and_clamp_throttle_limit | f32 | 0 | same | **it** > [62F8] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A24` | ignition_timing_sum_and_clamp_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A28` | ignition_timing_sum_and_clamp_rpm_limit_1 | f32 | 0 | same | **it** > [6624] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A2C` | ignition_timing_sum_and_clamp_rpm_limit_2 | f32 | 0 | same | **it** > [6624] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A30` | ignition_timing_sum_and_clamp_coolant_limit | f32 | 119 | same | **it** > [6350] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A34` | test_mode_3_timing_off | f32 | 0 | same | [7EB0] = ((([7F0C] + [8258] * 0.5) - **it**) - min([7EC0], [7EC4])) or ?<br>[7EB4] = ((([7F0C] + [8258] * 0.5) - **it**) - min([7EC0], [7EC4])) or ?<br>[7EB8] = ((([7F0C] + [8258] * 0.5) - **it**) - min([7EC0], [7EC4])) or ? | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A40` | timing_floor_coolant_under_39 | f32 | -39 | same | **it** > [6354] | `0x03F00C` logged_timing_bounds |
| `0x0D2A44` | timing_lowest_allowed | f32 | -20 | same | [7EE4] = **it** | `0x03F00C` logged_timing_bounds |
| `0x0D2A48` | press_timing_cap_trigger_dead_plate_airflow_limit | f32 | -5 | same | **it** > [62F4] | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A4C` | press_timing_cap_trigger_dead_coolant_limit | f32 | 200 | same | **it** > [6350] | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A50` | timing_cap_limit_62FC_unused | f32 | 120 | same | **it** > [62FC] | `0x03F00C` logged_timing_bounds |
| `0x0D2A54` | timing_cap_plate_limit_unused | f32 | 60 | same | **it** > [62F8] | `0x03F00C` logged_timing_bounds |
| `0x0D2A58` | timing_cap_fuel_value_limit_unused | f32 | 0 | same | [73E8] > **it** | `0x03F00C` logged_timing_bounds |
| `0x0D2A5C` | timing_cap_speed_choice_unused | f32 | 13 | same | **it** > [65FC] | `0x03F00C` logged_timing_bounds |
| `0x0D2A60` | cal_Map_Switch_Ramping_Adder_A | f32 | 0.7 | same | [7EC0] = min((**it** + [7EC0]), 69.65) or ? | `0x03F00C` logged_timing_bounds |
| `0x0D2A64` | cal_Map_Switch_Ramping_Adder_B | f32 | 0.7 | same | ((0.7 or **it**) + [7EC0])<br>min((0.7 + [7EC0]) or ((0.7 or **it**) + [7EC0]), 69.65) | `0x03F00C` logged_timing_bounds |
| `0x0D2A68` | timing_cap_intake_air_choice_unused | f32 | 60 | same | **it** > [6364] | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A6C` | timing_cap_pressure_warm_unused | f32 | 0 | same | [7ED4] = **it** or 5 | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A70` | timing_cap_pressure_cool_unused | f32 | 5 | same | [7ED4] = 0 or **it** | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A80` | timing_cap_rpm_4th_unused | f32 | 4000 | same | [7ED8] = 2800 or 4000 or 4000 or **it** or ? | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A84` | timing_cap_rpm_5th_unused | f32 | 4000 | same | [7ED8] = 2800 or 4000 or **it** or 4000 or ? | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A88` | timing_cap_rpm_6th_unused | f32 | 4000 | same | [7ED8] = 2800 or **it** or 4000 or 4000 or ? | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A8C` | timing_cap_rpm_automatic_unused | f32 | 2800 | same | [7ED8] = **it** or 4000 or 4000 or 4000 or ? | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A90` | timing_cap_degrees_4th_unused | f32 | 10 | same | [7ED0] = **it** | `0x03ED56` timing_cap_a_load_limit |
| `0x0D2A94` | timing_cap_degrees_5th_unused | f32 | 10 | same | [7ED0] = **it** | `0x03ED56` timing_cap_a_load_limit |
| `0x0D2A98` | timing_cap_degrees_other_gears_unused | f32 | 69.7 | same | [7ED0] = **it** | `0x03ED56` timing_cap_a_load_limit |
| `0x0D2A9C` | timing_cap_rpm_limit_unused | f32 | 12000 | same | **it** > [6624] | `0x03F00C` logged_timing_bounds |
| `0x0D2AA0` | timing_cap_load_limit_unused | f32 | 5 | same | **it** > [63F8] | `0x03F00C` logged_timing_bounds |
| `0x0D2AA4` | clutch_lift_retard_rpm_rise_10 | f32 | 10 | same | **it** > [6634] | `0x03EEB2` clutch_lift_retard_trigger |
| `0x0D2AA8` | clutch_lift_retard_rpm_allowed_again | f32 | 7900 | same | [6624] > **it** | `0x03EEB2` clutch_lift_retard_trigger |
| `0x0D2AAC` | clutch_lift_retard_rpm_off | f32 | 8000 | same | [6624] > **it** | `0x03EEB2` clutch_lift_retard_trigger |
| `0x0D2AB0` | clutch_lift_retard_coolant_min | f32 | 0 | same | **it** > [6350] | `0x03EEB2` clutch_lift_retard_trigger |
| `0x0D2AB4` | clutch_lift_retard_speed_min | f32 | 20 | same | **it** > [65FC] | `0x03EEB2` clutch_lift_retard_trigger |
| `0x0D2AB8` | clutch_lift_pull_trigger_rpm_limit | f32 | 0 | same | **it** > [6624] | `0x03EF58` clutch_lift_pull_trigger |
| `0x0D2ABC` | clutch_lift_retard_end_step | f32 | 100 | same | [7EC8] = max(([7EC8] - **it**), 0) | `0x03F00C` logged_timing_bounds |
| `0x0D2AC0` | closed_throttle_blend_weight_rpm_limit_1 | f32 | 6000 | same | **it** > [6624] | `0x03FBBC` closed_throttle_blend_weight |
| `0x0D2AC4` | closed_throttle_blend_weight_rpm_limit_2 | f32 | 6000 | same | **it** > [6624] | `0x03FBBC` closed_throttle_blend_weight |
| `0x0D2AC8` | closed_throttle_blend_weight_speed_limit_high | f32 | 200 | same | **it** > [65FC] | `0x03FBBC` closed_throttle_blend_weight |
| `0x0D2ACC` | closed_throttle_blend_weight_speed_limit_low | f32 | 0 | same | **it** > [65FC] | `0x03FBBC` closed_throttle_blend_weight |
| `0x0D2AD0` | closed_throttle_blend_weight_blend_weight_k_step_down | f32 | 0.0156 | same | [7F10] = limit(([7F10] - **it**), 0 to 1) or limit(([7F10] - **it**) or 0, 0 to 1) or ?<br>returns limit(([7F10] - **it**), 0 to 1) or ? | `0x03FBBC` closed_throttle_blend_weight |
| `0x0D2AD4` | closed_throttle_blend_weight_blend_weight_k_step_up | f32 | 0.0156 | same | ([7F10] + **it**)<br>limit(([7F10] - 0.0156) or 0 or ([7F10] + **it**), 0 to 1) | `0x03FBBC` closed_throttle_blend_weight |
| `0x0D2AD8` | closed_throttle_timing_coast_timing_table_part_step_up | f32 | 0 | same | [7F14] = min(([7F14] + **it**), [7F50]) | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AE0` | closed_throttle_timing_step | f32 | 20 | same | [7F28] = min(([7F28] + **it**), [7F2C])<br>[7F28] = max(([7F28] - **it**), [7F2C]) | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AE4` | closed_throttle_blend_step | f32 | 0.07 | same | [7F20] = min(table 0ADB9C, ([7F20] + **it**))<br>[7F20] = max(([7F20] - **it**), 10) | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AE8` | cal_Timing_Blend_Lookup_Input_Threshold | f32 | 10 | same | [7F20] = max(([7F20] - 0.07), **it**)<br>[7F20] = **it** | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AEC` | low_idle_timing_map_rpm_off_unused | f32 | 700 | same | **it** > [6624] | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AF0` | closed_throttle_rpm_limit_600 | f32 | 600 | same | **it** > [6624] | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AF4` | closed_throttle_value_7F34_A | f32 | 69.65 | same | [7F34] = **it** or 69.65 | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AF8` | coast_timing_upper_limit_unused | f32 | 69.65 | same | [7F34] = 69.65 or **it** | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2AFC` |  | f32 | -3 | same | **it** > [6354] | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2B00` | after_start_timing_rpm_limit_unused | f32 | 10000 | same | **it** > [6624] | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2B04` | after_start_timing_fade_step | f32 | 0.35 | same | [7F38] = max(([7F38] - **it**), 0) | `0x03FCA2` closed_throttle_timing_calc |
| `0x0D2B18` |  | f32 | 0 | same | **it** > [9230]<br>**it** > [9234]<br>**it** > [9164] | `0x03FFD6` timing_reference_weight_from_cam_state |
| `0x0D2B1C` | cal_Timing_Blend_Ratio_Ceiling | f32 | 1 | same | [7F3C] = max(([7F3C] - **it**), 0)<br>returns 0x02999C() or max(([7F3C] - **it**), 0) | `0x03FFD6` timing_reference_weight_from_cam_state |
| `0x0D8A6C` | spark_state_engine_stopped_limit | u16 | 2736 | same | **it** >= 250 | `0x03EA62` spark_state_engine_stopped |

## Cells in the list

| Cell | Project name |
|---|---|
| `[318C]` | ctl7904_centre_rec |
| `[31A4]` | iat_soak_kept_unused |
| `[31AC]` | coolant_soak_kept_unused |
| `[31B4]` | kept_never_changed |
| `[31BC]` | idle_balance_fuel_kept |
| `[43FC]` | rear_o2_volts_raw |
| `[5E64]` | gearbox_torque_cut_pct |
| `[5E74]` | passes_since_gearbox_request |
| `[620C]` | manifold_pressure |
| `[62DC]` | throttle_plate_angle |
| `[62F4]` | plate_airflow_step |
| `[62F8]` | plate_opening_above_idle_plate |
| `[62FC]` | plate_change_airflow_step |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_at_start |
| `[6364]` | intake_air_temp |
| `[63C4]` | mass_airflow_gps |
| `[63F8]` | engine_load |
| `[63FC]` | load_cell_delta |
| `[6458]` | tumble_valve_1_open_pct |
| `[645C]` | tumble_valve_2_open_pct |
| `[64D8]` | accel_pedal |
| `[64E0]` | pedal_percent_change_2_passes |
| `[653C]` | front_o2_lambda_atm_comp |
| `[6540]` | front_o2_lambda_lag |
| `[65F0]` | crank_step_two_turns |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6634]` | rpm_change |
| `[67EC]` | passes_since_cranking |
| `[6810]` | gear_estimate |
| `[6898]` | atm_pressure_current |
| `[68A0]` | atm_kept_passes |
| `[69F4]` | vapour_flow_gps |
| `[6A22]` | vapour_valve_open_passes |
| `[73E8]` | transient_airpressure_factor |
| `[7400]` | transient_fuel_multiplier |
| `[77D8]` | post_lean_target_step_now |
| `[77DC]` | cl_target_part_033CC0 |
| `[7800]` | cl_target_warmup_limit |
| `[798C]` | ol_enrichment |
| `[79A4]` | exhaust_temp_estimate |
| `[79A8]` | exhaust_temp_estimate_slow |
| `[79AC]` | exhaust_temp_steady |
| `[79C4]` | ol_delay_word |
| `[79F0]` | exhaust_temp_over_count |
| `[7A08]` | drive_off_enrich |
| `[7A0E]` | passes_in_gear |
| `[7A14]` | post_start_target_term |
| `[7A18]` | post_start_7A14_left |
| `[7A1C]` | post_start_calls |
| `[7A20]` | hot_coolant_enrichment |
| `[7A2C]` | hot_coolant_enrichment_cell |
| `[7A30]` | hot_enrich_plate |
| `[7A34]` | hot_enrich_rpm |
| `[7A38]` | hot_enrich_step |
| `[7A3F]` | hot_enrich_load_passes_a |
| `[7A40]` | hot_enrich_load_passes_b |
| `[7A44]` | vapour_fuel_taken_out |
| `[7A48]` | vapour_fuel_share_lagged |
| `[7A50]` | vapour_fuel_start_passes |
| `[7A51]` | vapour_lag_passes_a |
| `[7A52]` | vapour_lag_passes_b |
| `[7A58]` | vapour_flow_lag_factor |
| `[7A68]` | vapour_fuel_coolant |
| `[7A78]` | per_cyl_addend_0 |
| `[7A7C]` | per_cyl_addend_1 |
| `[7A80]` | per_cyl_addend_2 |
| `[7A88]` | per_cyl_addend_cap_0 |
| `[7A8C]` | per_cyl_addend_cap_1 |
| `[7A90]` | per_cyl_addend_cap_2 |
| `[7AAC]` | idle_target_last_fuel_balance |
| `[7AB0]` | stable_895C_pass_count |
| `[7AB8]` | soak_blend_zero |
| `[7AC0]` | injector_factor_part_b |
| `[7AD4]` | rpm_copy |
| `[7AD8]` | coolant_copy_fuel |
| `[7AE8]` | neutral_fuel_target_value |
| `[7AEC]` | passes_since_67EE_copy |
| `[7AF1]` | trip_trim_off_store_passes |
| `[7AF4]` | fn382C2_x_out |
| `[7AF8]` | fn382C2_ofs |
| `[7B08]` | dual_acc_a_part_1 |
| `[7B0C]` | dual_acc_a_part_2 |
| `[7B10]` | dual_acc_a_limited |
| `[7B14]` | fn382C2_acc_a |
| `[7B18]` | dual_acc_b_part_1 |
| `[7B1C]` | dual_acc_b_part_2 |
| `[7B20]` | dual_acc_b_limited |
| `[7B24]` | fn382C2_acc_b |
| `[7B34]` | fn382C2_ramp |
| `[7B3A]` | fn382C2_cnt16 |
| `[7B3C]` | fn382C2_cnt8 |
| `[7B54]` | idle_balance_fuel_step_now |
| `[7B58]` | idle_balance_step_a |
| `[7B5C]` | idle_balance_step_b |
| `[7B98]` | blk7B7C_mult_M |
| `[7BA8]` | rich_target_part |
| `[7BAC]` | rich_target_part_raw |
| `[7BB2]` | cl_hold_off_count |
| `[7BB4]` | rear_o2_volts_copy |
| `[7BD0]` | post_cut_wait |
| `[7BD8]` | cl_target_max_now |
| `[7BDC]` | cl_target_max |
| `[7BE4]` | air_pump_fuel |
| `[7BE8]` | addend_7BE4_goal |
| `[7C02]` | addend_7BE4_on_passes |
| `[7C1C]` | high_load_term_off |
| `[7C22]` | window_7C20_passes_in |
| `[7C24]` | window_7C20_passes_out |
| `[7C34]` | tipin_factor_d_state |
| `[7C62]` | tipin_factor_d_countdown |
| `[7C70]` | overrun_resume_band_latch |
| `[7C74]` | overrun_resume_band_adders |
| `[7C7C]` | overrun_resume_rpm_adders |
| `[7C80]` | overrun_delay_other_base |
| `[7C82]` | overrun_passes_since_pedal_released |
| `[7C84]` | overrun_delay_add_1 |
| `[7C86]` | overrun_delay_add_step_2 |
| `[7C88]` | overrun_delay_add_a |
| `[7C8A]` | overrun_delay_add_b |
| `[7C8C]` | overrun_delay_base |
| `[7CA8]` | overrun_neutral_edge_passes |
| `[7CAA]` | overrun_cut_count |
| `[7CAC]` | pedal_released_passes_7CAC |
| `[7CAE]` | overrun_passes |
| `[7CB0]` | overrun_65BF_edge_passes_left |
| `[7CC0]` | rev_limit_rpm_copy |
| `[7CC4]` | rev_limit_speed_copy |
| `[7CC8]` | speed_suspect_count |
| `[7CCA]` | parked_rev_limit_count_a |
| `[7CCC]` | parked_rev_passes_4000 |
| `[7CCE]` | parked_limit_timer_a |
| `[7CD0]` | parked_limit_timer_b |
| `[7CD6]` | speed_sample_passes |
| `[7CE6]` | speed_limit_quiet_passes |
| `[7CE7]` | speed_limit_active_passes |
| `[7CEC]` | boost_limit_value |
| `[7CF0]` | boost_limit_state |
| `[7D04]` | torque_cap_percent |
| `[7D0C]` | no_cut_hold |
| `[7D0E]` | torque_cut_passes |
| `[7D1C]` | torque_cut_message_age |
| `[7D58]` | injector_ratio_start_cell |
| `[7D5C]` | fuel_ratio_lag_fast |
| `[7D60]` | fuel_ratio_lag_60 |
| `[7D64]` | fuel_ratio_lag_64 |
| `[7D68]` | fn_03CD4A_out |
| `[7D6C]` | vapour_fuel_share |
| `[7D70]` | vapour_share_up_step |
| `[7D74]` | vapour_step_wait |
| `[7D78]` | vapour_step_count |
| `[7D7A]` | vapour_step_passes |
| `[7E64]` | tank_pressure_test_value |
| `[7E68]` | test_pressure |
| `[7E70]` | tank_pressure_test_wait |
| `[7E74]` | no_spark_counts_allowed |
| `[7E8E]` | coils_off_count |
| `[7EB0]` | timing_total_minus_cap_slot0 |
| `[7EB4]` | timing_no_idle_slot_1 |
| `[7EB8]` | timing_no_idle_slot_2 |
| `[7EC0]` | timing_cap_A |
| `[7EC4]` | timing_cap_b |
| `[7EC8]` | clutch_lift_retard_deg |
| `[7ED0]` | timing_cap_by_gear |
| `[7ED4]` | pressure_timing_cap_word_a_unused |
| `[7ED8]` | press_cap_rpm_limit |
| `[7EE4]` | timing_floor |
| `[7EE8]` | cut_passes_for_timing |
| `[7EE9]` | passes_since_fuel_cut_began |
| `[7EFC]` | press_cap_passes |
| `[7EFE]` | throttle_closed_passes |
| `[7F00]` | press_cap_step_passes |
| `[7F01]` | chain2_window_counter |
| `[7F02]` | steering_timing_passes_left |
| `[7F0C]` | timing_base_term |
| `[7F10]` | blend_weight_k |
| `[7F14]` | coast_timing_table_part |
| `[7F20]` | coast_timing_unused_part |
| `[7F28]` | coast_timing_stepped |
| `[7F2C]` | coast_timing_goal |
| `[7F34]` | coast_idle_timing_upper_limit |
| `[7F38]` | after_start_timing_extra |
| `[7F3C]` | base_timing_reference_cap_weight |
| `[7F50]` | coast_timing_rpm_table |
| `[7FBC]` | cold_start_retard |
| `[8258]` | knock_advance_max_blended |
| `[895C]` | idle_speed_target_final |
| `[89C4]` | idle_map_correction |
| `[8EAC]` | engine_off_seconds_keyon |
| `[9164]` | cam_position_ch0_f32 |
| `[9230]` | cam_target_lagged_ch0_f32 |
| `[9234]` | cam_2_target_in_use |
| `[9FA6]` | misfire_passes_this_1000_turns |
| `[9FAA]` | misfires_in_1000_turns |
| `[AC6C]` | leak_test_pressure |
