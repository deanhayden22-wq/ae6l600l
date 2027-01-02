# Numbers no definition names: Fuel, closed loop and learning

297 single numbers read by the code at `0x02E000`..`0x035FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
**What stands out**

* **The tune changed none of these numbers.** 20.19c and 20.19e carry the stock value in every row.
* **Richest open loop:** `0x0CBE04` = 0.52. The open loop sum (`[798C]` + `[7A20]`) never adds more than 52 %, which is about 9.7 AFR. The cold-start sum has its own limit, `0x0CBE00` = 0.65.
* **Closed loop correction:** upper limit `0x0CBEDC` = 1.25, lower limit from `0x0CBF28` = 0.75 on; learned fuel `0x0CC064` / `0x0CC068` = -25 % / +25 %.
* **Learned fuel is only updated** with coolant 75 to 95 °C (`0x0CC024`, `0x0CC028`) and airflow 1.6 to 80 g/s (`0x0CC070`, `0x0CC080`). At 80 g/s and above the last cell is used but not changed.
* **Closed loop target:** never under 0.85 (`0x0CBF3C`), cell `[77BC]`.
* **Closed loop is refused** under -15 °C coolant (`0x0CBE64`).
* **Switched off by their value:** engine speeds of 10000 to 13000 rpm (`0x0CBF14`..`0x0CBF20`, `0x0CBFD0`..`0x0CBFDC`, `0x0CC040`), and coolant or intake limits of 119 °C, the top of the sensor.
<!-- notes -->

| Address | Name | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|---|
| `0x0C472C` | eeprom_writeback_pass_eeprom_writeback_state_limit | u8 | 3 | same | [7244] >= **it** | `0x02EB02` eeprom_writeback_pass |
| `0x0C5054` | ctl7904_init_tail_ctl7904_centre_rec_limit_1 | f32 | 0.028 | same | **it** > [318C]<br>[318C] = ((-0.01 / -1) + **it**)<br>[7944] = ((0.01 / 1) + ((-0.01 / -1) + **it**)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0C505C` | ctl7904_filter_start_ctl7904_centre_rec_value_low | f32 | -0.01 | same | [318C] = ((**it** / -1) + 0.028)<br>[7944] = ((0.01 / 1) + ((**it** / -1) + 0.028))<br>returns ((0.01 / 1) + ((**it** / -1) + 0.028)) | `0x035E88` ctl7904_filter_start |
| `0x0C5060` | ctl7904_init_tail_ctl7904_centre_rec_limit_2 | f32 | -0.024 | same | **it** > [318C]<br>[318C] = ((0.004 / -1) + **it**)<br>[7944] = ((-0.01 / 1) + ((0.004 / -1) + **it**)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0C5068` | ctl7904_filter_start_ctl7904_centre_rec_value_high | f32 | 0.004 | same | [318C] = ((**it** / -1) + -0.024)<br>[7944] = ((-0.01 / 1) + ((**it** / -1) + -0.024)) | `0x035E88` ctl7904_filter_start |
| `0x0C5298` | ptr_table_state_block_update_afc_model_out_a_step_up | f32 | 0 | same | [76D8] = ((? + ?) + **it**) | `0x032204` ptr_table_state_block_update_0x032204 |
| `0x0CBBD0` | crank_test_addend_kept_test_mode_key_presses_limit_1 | u8 | 255 | same | [3168] >= **it** | `0x02FDE0` crank_test_addend_update |
| `0x0CBBD1` | crank_test_addend_kept_test_mode_key_presses_limit_2 | u8 | 255 | same | [3168] >= **it** | `0x02FDE0` crank_test_addend_update |
| `0x0CBBD2` | ffb_sum_and_clamp_limit | u8 | 0 | same | **it** = 90 | `0x02FFE0` ffb_sum_and_clamp |
| `0x0CBBD3` | post_start_addend_a_post_start_a_start_kind_value | u8 | 1 | same | [7368] = **it** | `0x0304BE` post_start_addend_a_update |
| `0x0CBBD4` | load_or_pressure_for_wall_model_limit | u8 | 0 | same | **it** = 1<br>returns **it** | `0x0312BC` load_or_pressure_for_wall_model |
| `0x0CBBD5` | transient_rate_and_follower_overrun_cut_tier_limit | u8 | 3 | same | [7C9A] >= **it** | `0x0312DE` transient_rate_and_follower |
| `0x0CBBD6` | closed_loop_wait_passes_745B | u8 | 4 | same | [745B] >= **it**<br>[745C] >= **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBBD8` | post_cut_hold_count_crank_step_two_turns_value_1 | u8 | 0 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_count |
| `0x0CBBD9` | post_cut_hold_count_crank_step_two_turns_value_2 | u8 | 6 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_count |
| `0x0CBBDA` | post_cut_hold_count_crank_step_two_turns_value_3 | u8 | 12 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_count |
| `0x0CBBDB` | post_cut_hold_count_crank_step_two_turns_value_4 | u8 | 18 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_count |
| `0x0CBBDC` | post_cut_hold_count_overrun_cut_tier_limit | u8 | 2 | same | [7C9A] >= **it** | `0x031A6A` post_cut_hold_count |
| `0x0CBBDD` | post_cut_hold_count_cut_tier_passes_limit | u8 | 63 | same | [7468] >= **it** | `0x031A6A` post_cut_hold_count |
| `0x0CBBDE` | post_cut_hold_count_post_cut_hold_firings_value | u8 | 144 | same | [7464] = **it** | `0x031A6A` post_cut_hold_count |
| `0x0CBBDF` | ptr_table_state_block_update_limit | u8 | 0 | same | **it** = 1 | `0x032204` ptr_table_state_block_update_0x032204 |
| `0x0CBBE0` | afc_hi_bound_select_afc_bound_mode_counter_value | u8 | 1 | same | [77B6] = **it** | `0x032B5E` afc_hi_bound_select |
| `0x0CBBE1` | afc_lo_bound_margin | u8 | 20 | same | **it** or (**it** + -1) or (**it** or (**it** + -1) + -1) > 0 | `0x032E28` afc_lo_bound_update |
| `0x0CBBE2` | cl_target_step_on_enable_limit_low | u8 | 0 | same | **it** = -1 | `0x033658` cl_target_step_on_enable |
| `0x0CBBE3` | cl_target_warmup_limit_no2 | u8 | 255 | same | **it** = -1 | `0x033FCE` cl_target_warmup_limit_calc |
| `0x0CBBE4` | learned_fuel_steady_limit_1 | u8 | 128 | same | [78A7] >= **it** | `0x0345A4` learned_fuel_steady_check |
| `0x0CBBE5` | learned_fuel_steady_limit_2 | u8 | 128 | same | [78A8] >= **it** | `0x0345A4` learned_fuel_steady_check |
| `0x0CBBE6` | learned_fuel_gate_afl_vote_passes_limit | u8 | 78 | same | [789C] >= **it** | `0x034778` learned_fuel_gate |
| `0x0CBBE7` | afl_learning_afl_steady_passes_limit | u8 | 63 | same | [78A9] >= **it** | `0x034884` afl_learning_step |
| `0x0CBBE8` | afl_learning_afl_window_samples_limit_high | u8 | 40 | same | [7881] >= **it**<br>[7881] = **it** | `0x034884` afl_learning_step |
| `0x0CBBE9` | afl_learning_afl_window_samples_limit_low | u8 | 16 | same | [7881] >= **it**<br>[7881] = **it** | `0x034884` afl_learning_step |
| `0x0CBBEA` | afl_learning_afl_window_votes_limit_1 | u8 | 113 | same | [7882] >= 113 or **it** | `0x034884` afl_learning_step |
| `0x0CBBEB` | afl_learning_afl_window_votes_limit_2 | u8 | 144 | same | [7882] >= **it** | `0x034884` afl_learning_step |
| `0x0CBBEC` | afl_learning_afl_window_votes_limit_3 | u8 | 113 | same | [7882] >= **it** or 113 | `0x034884` afl_learning_step |
| `0x0CBBED` | afl_learning_afl_window_votes_limit_4 | u8 | 144 | same | [7882] >= **it** | `0x034884` afl_learning_step |
| `0x0CBBEE` | afc_lag_window_counter_afl_window_passes_limit | u8 | 20 | same | [789E] >= **it** | `0x034C54` afc_lag_window_counter |
| `0x0CBBEF` | learn_7904_wait_count | u8 | 1 | same | [7986] >= **it** | `0x03580C` ctl7904_periodic_learn_gate |
| `0x0CBBF0` | rear_trim_filter_and_vote_limit_1 | u8 | 1 | same | [794E] >= **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBBF1` | rear_trim_filter_and_vote_limit_2 | u8 | 1 | same | [794F] >= **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBC1C` | start_history_clear_start_history_passes_a_limit | u16 | 63 | same | [72C4] >= **it** | `0x02F768` start_history_clear |
| `0x0CBC1E` | short_restart_flags_cranking_passes_limit | u16 | 500 | same | [72C6] >= **it** | `0x02F57E` short_restart_flags |
| `0x0CBC20` | crank_test_addend_fuel_pump_command_count_limit | u16 | 65535 | same | [3164] >= **it** | `0x02FDE0` crank_test_addend_update |
| `0x0CBC22` | crank_test_addend_test_pulse_cycle_count_limit_1 | u16 | 65535 | same | [7304] >= **it** | `0x02FDE0` crank_test_addend_update |
| `0x0CBC24` | crank_test_addend_test_pulse_cycle_count_limit_2 | u16 | 65535 | same | [7304] >= **it** | `0x02FDE0` crank_test_addend_update |
| `0x0CBC26` | transient_residual_run_passes_limit | u16 | 875 | same | [67EC] >= **it** | `0x030C38` transient_residual_writer |
| `0x0CBC28` | transient_multiplier_seed_decay_run_passes_limit | u16 | 13 | same | [67EC] >= **it** | `0x03110C` transient_multiplier_seed_decay |
| `0x0CBC2A` | transient_residual_transient_hold_limit_value_low | u16 | 25 | same | [7404] = 625 or **it** | `0x030C38` transient_residual_writer |
| `0x0CBC2C` | transient_residual_transient_hold_limit_value_high | u16 | 625 | same | [7404] = **it** or 25 | `0x030C38` transient_residual_writer |
| `0x0CBC2E` | afc_g1_predicate_afc_hi_bound_timer_value | u16 | 1250 | same | [77B0] = **it** | `0x032CE8` afc_g1_predicate |
| `0x0CBC30` | afc_g2_predicate_afc_lo_bound_timer_value | u16 | 0 | same | [77B2] = **it** | `0x032D52` afc_g2_predicate |
| `0x0CBC32` | cl_lambda_target_and_reference_cl_target_dead_count_a_limit | u16 | 65535 | same | [785C] >= **it** | `0x033460` cl_lambda_target_and_reference |
| `0x0CBC34` | cl_lambda_target_and_reference_cl_target_dead_count_b_limit | u16 | 65535 | same | [785E] >= **it** | `0x033460` cl_lambda_target_and_reference |
| `0x0CBC36` | cl_target_step_on_enable_passes_since_throttle_change_limit | u16 | 0 | same | [7858] > **it**<br>[785A] > **it** | `0x033658` cl_target_step_on_enable |
| `0x0CBC38` | post_lean_task_wrapper_post_lean_wait_zero_limit | u16 | 0 | same | [7856] >= **it** | `0x033380` post_lean_task_wrapper |
| `0x0CBC3A` | post_lean_passes_count_post_lean_passes_left_limit_low | u16 | 654 | same | (table 0ACE54 + [7824]) > **it**<br>[7824] = **it** or (table 0ACE54 + [7824]) or 2188 | `0x033AD4` post_lean_passes_count |
| `0x0CBC3C` | post_lean_passes_count_post_lean_passes_left_limit_high | u16 | 2188 | same | (table 0ACE60 + [7824]) > **it**<br>[7824] = 654 or (table 0ACE54 + [7824]) or **it** | `0x033AD4` post_lean_passes_count |
| `0x0CBC3E` | cl_target_part_zero_write_passes_limit | u16 | 0 | same | [7860] >= **it** | `0x033DBE` cl_target_part_zero_update |
| `0x0CBC40` | learned_fuel_gate_afl_gate_vapour_state_limit | u16 | 29 | same | [7898] >= **it** | `0x034778` learned_fuel_gate |
| `0x0CBC42` | afl_start_wait_afl_gate_vapour_state_limit_low | u16 | 88 | same | [7898] >= **it** or 244<br>[7880] = ? | `0x034CC8` afl_start_wait_check |
| `0x0CBC44` | afl_start_wait_afl_gate_vapour_state_limit_high | u16 | 244 | same | [7898] >= 88 or **it** | `0x034CC8` afl_start_wait_check |
| `0x0CBC46` | afl_wait_after_change_afl_vote_window_value | u16 | 0 | same | [787C] = **it** | `0x034CEE` afl_wait_after_change |
| `0x0CBC48` | rear_trim_learn_limit | u16 | 0 | same | ? >= **it** | `0x0358A0` rear_trim_learn_permit |
| `0x0CBC4A` | rear_trim_learn_rear_learn_vapour_state_limit | u16 | 20 | same | [7984] >= **it** | `0x0358A0` rear_trim_learn_permit |
| `0x0CBC4C` | rear_trim_filter_and_vote_ctl7904_allowed_count_limit | u16 | 31 | same | [7988] >= **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBC4E` | rear_trim_filter_and_vote_rear_trim_start_word_limit_1 | u16 | 357 | same | [794C] >= **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBC50` | rear_trim_filter_and_vote_rear_trim_start_word_limit_2 | u16 | 668 | same | [794C] >= **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBC52` | rear_trim_filter_and_vote_rear_trim_start_word_limit_3 | u16 | 357 | same | [794C] >= **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBC54` | rear_trim_filter_and_vote_rear_trim_start_word_limit_4 | u16 | 668 | same | [794C] >= **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBC56` | rear_trim_filter_and_vote_limit_3 | u16 | 156 | same | [794A] >= **it**<br>[794A] = **it** | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CBC58` | rear_trim_far_off_count_rear_trim_far_off_passes_limit | u16 | 255 | same | [7948] >= **it** | `0x035E2C` rear_trim_far_off_count |
| `0x0CBDB8` | crank_flag_rpm_margin | f32 | 200 | same | [6624] > ([72A8] - **it**) | `0x02EF56` crank_flag_calc |
| `0x0CBDBC` | injection_angle_by_valves_pedal_limit_1 | f32 | 0 | same | **it** > [64D8] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDC0` | injection_angle_by_valves_pedal_limit_2 | f32 | 0 | same | **it** > [64D8] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDC4` | injection_angle_by_valves_throttle_limit_1 | f32 | 0 | same | **it** > [62F8] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDC8` | injection_angle_by_valves_throttle_limit_2 | f32 | 0 | same | **it** > [62F8] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDCC` | injection_angle_by_valves_cam_position_ch1_f32_limit_1 | f32 | 1000 | same | **it** > [9168] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDD0` | injection_angle_by_valves_cam_position_ch1_f32_limit_2 | f32 | 1000 | same | **it** > [9168] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDD4` | injection_angle_by_valves_cam_position_ch0_f32_limit_1 | f32 | 1000 | same | **it** > [9164] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDD8` | injection_angle_by_valves_cam_position_ch0_f32_limit_2 | f32 | 1000 | same | **it** > [9164] | `0x02F2D8` injection_angle_by_valves |
| `0x0CBDDC` | short_restart_flags_rpm_limit | f32 | 800 | same | [6624] > **it** | `0x02F57E` short_restart_flags |
| `0x0CBDE0` | start_term_smooth_cranking_rpm_factor_smoothing | f32 | 0.5 | same | [72EC] = smooth([72F0], [72EC], **it**)<br>returns smooth([72F0], [72EC], **it**) | `0x02FAA6` start_term_smooth |
| `0x0CBDE4` | long_crank_fuel_cut_back_long_crank_fuel_factor_floor | f32 | 0.3 | same | [72F4] = max(([72F4] - 0.023), **it**) | `0x02FB96` long_crank_fuel_cut_back |
| `0x0CBDE8` | long_crank_fuel_cut_back_long_crank_fuel_factor_step_down | f32 | 0.023 | same | [72F4] = max(([72F4] - **it**), 0.3) | `0x02FB96` long_crank_fuel_cut_back |
| `0x0CBDEC` | crank_test_addend_coolant_limit_low | f32 | 118 | same | **it** > [6350] | `0x02FDE0` crank_test_addend_update |
| `0x0CBDF0` | crank_test_addend_coolant_limit_high | f32 | 119 | same | **it** > [6350] | `0x02FDE0` crank_test_addend_update |
| `0x0CBDF4` | crank_test_addend_value | f32 | 0 | same | [7300] = **it** | `0x02FDE0` crank_test_addend_update |
| `0x0CBDF8` | crank_test_addend_ceiling | f32 | 0 | same | [7300] = min(([7300] + 0), **it**) | `0x02FDE0` crank_test_addend_update |
| `0x0CBDFC` | crank_test_addend_step_up | f32 | 0 | same | [7300] = min(([7300] + **it**), 0) | `0x02FDE0` crank_test_addend_update |
| `0x0CBE00` | limit_cold_start_sum | f32 | 0.65 | same | [730C] = limit((... * [7340]), 0 to 32)<br>[7310] = limit((((... + [7B44]) + [7A78]) * [7340]), 0 to 32)<br>[7314] = limit((((... + [7B48]) + [7A7C]) * [7340]), 0 to 32) | `0x02FFE0` ffb_sum_and_clamp |
| `0x0CBE04` | limit_open_loop_sum | f32 | 0.52 | same | min(([798C] + [7A20]), **it**)<br>max(min(([798C] + [7A20]), **it**), (min(([73A4] + [7BE4]), 0.65) + ([7354] + [7374])))<br>(([7BCC] + [7BA8]) + max(min(([798C] + [7A20]), **it**), (min(([73A4] + [7BE4]), 0.65) + ([7354] + [7374])))) | `0x02FFE0` ffb_sum_and_clamp |
| `0x0CBE08` | shortest_pulse_us | f32 | 300 | same | [733C] = **it** or 0 | `0x02FF8E` set_pulse_lower_clamp |
| `0x0CBE10` | post_start_addend_a_start_coolant_limit | f32 | 119 | same | **it** > [6354] | `0x0304BE` post_start_addend_a_update |
| `0x0CBE14` | post_start_addend_a_idle_speed_target_final_margin | f32 | 10000 | same | ([895C] + **it**) > [6624] | `0x0304BE` post_start_addend_a_update |
| `0x0CBE18` | post_start_addend_b_post_start_b_value_1_value | f32 | 1 | same | [7388] = **it** | `0x03082E` post_start_addend_b_update |
| `0x0CBE1C` | post_start_addend_b_post_start_b_value_2_value | f32 | 1 | same | [738C] = **it** | `0x03082E` post_start_addend_b_update |
| `0x0CBE20` | transient_fuel_terms_transient_t2_factor | f32 | 0.02 | same | [73F4] = ((([73D8] * **it**) * [742C]) * [73E8]) | `0x030F02` transient_fuel_terms |
| `0x0CBE24` | transient_fuel_terms_load_change_fast_factor | f32 | 0.3 | same | ([73D8] * **it**)<br>(([73D8] * **it**) * [7430])<br>((([73D8] * 0.02) * [742C]) or (([73D8] * **it**) * [7430]) or ([73D8] * **it**) * ?) | `0x030F02` transient_fuel_terms |
| `0x0CBE28` | transient_fuel_terms_transient_t3_factor | f32 | 0 | same | [73F8] = ((table 0ACD0C * ([73DC] * **it**)) * [73E8])<br>returns ((table 0ACD0C * ([73DC] * **it**)) * [73E8]) | `0x030F02` transient_fuel_terms |
| `0x0CBE2C` | transient_fuel_terms_load_change_slow_factor | f32 | 0 | same | ([73DC] * **it**)<br>((table 0ACD0C * ([73DC] * 0)) or table 0ACD20 * [73E8] or ([73DC] * **it**)) | `0x030F02` transient_fuel_terms |
| `0x0CBE30` | transient_rate_and_follower_load_history_1_limit_high | f32 | 10 | same | **it** > ([7408] - [7410])<br>[73EC] = **it** or 0 or -10 or ([7408] - [7410]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE34` | transient_rate_and_follower_load_history_1_limit_low | f32 | -10 | same | **it** > ([7408] - [7410])<br>[73EC] = 10 or 0 or **it** or ([7408] - [7410]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE38` | transient_rate_and_follower_ffb_follower_fast_smoothing | f32 | 0.014 | same | [73D0] = [740C] or smooth([73B0], [73D0], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE3C` | transient_rate_and_follower_wall_model_load_input_smoothing_1 | f32 | 0.08 | same | smooth([73B0], [73D0], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE40` | transient_rate_and_follower_wall_load_slow_smoothing | f32 | 0.014 | same | [73D4] = [740C] or smooth([73B0], [73D4], **it**)<br>returns [740C] or smooth([73B0], [73D4], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE44` | transient_rate_and_follower_wall_model_load_input_smoothing_2 | f32 | 0.015 | same | smooth([73B0], [73D4], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE48` | transient_rate_and_follower_wall_model_load_input_limit_1 | f32 | 0.05 | same | **it** > ([73B0] - [73D0]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE4C` | transient_rate_and_follower_wall_model_load_input_limit_2 | f32 | -0.05 | same | **it** > ([73B0] - [73D0]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE50` | transient_rate_and_follower_wall_model_load_input_limit_3 | f32 | 0 | same | **it** > ([73B0] - [73D4]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE54` | transient_rate_and_follower_wall_model_load_input_limit_4 | f32 | 0 | same | **it** > ([73B0] - [73D4]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE58` | transient_rate_and_follower_load_change_two_passes_limit_low | f32 | -19.5 | same | **it** > [73EC] | `0x0312DE` transient_rate_and_follower |
| `0x0CBE5C` | transient_rate_and_follower_load_change_two_passes_limit_high | f32 | 0.975 | same | **it** > [73EC] | `0x0312DE` transient_rate_and_follower |
| `0x0CBE60` | transient_multiplier_seed_decay_transient_mult_decay_value | f32 | 1 | same | [73FC] = **it** | `0x03110C` transient_multiplier_seed_decay |
| `0x0CBE64` | closed_loop_coolant_min | f32 | -15 | same | **it** > [6350] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE68` | closed_loop_vacuum_limit_A | f32 | 570 | same | ([6898] - [620C]) > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE6C` | closed_loop_vacuum_limit_B | f32 | 580 | same | ([6898] - [620C]) > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE70` | closed_loop_rpm_limit_A | f32 | 1000 | same | [6624] > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE74` | closed_loop_rpm_limit_B | f32 | 1100 | same | [6624] > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE78` | closed_loop_7BA8_max | f32 | 0.11 | same | **it** > [7BA8] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE7C` | closed_loop_permission_cl_target_part_limit_low | f32 | -0.03 | same | **it** > [77DC] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE80` | closed_loop_permission_cl_target_part_limit_high | f32 | 0 | same | **it** > [77DC] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE84` | closed_loop_permission_cl_target_warmup_limit_low | f32 | -5 | same | **it** > [7800] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE88` | closed_loop_permission_cl_target_warmup_limit_high | f32 | 5 | same | **it** > [7800] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE8C` | closed_loop_77C0_low_off | f32 | 0.5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE90` | closed_loop_77C0_low_on | f32 | 0.5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE94` | closed_loop_77C0_high_on | f32 | 5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE98` | closed_loop_77C0_high_off | f32 | 5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBEA0` | closed_loop_pressure_hysteresis | f32 | 20 | same | (table 0AD458 - **it**) > [620C] | `0x03161E` closed_loop_permission_writer |
| `0x0CBEA4` | closed_loop_target_77C8_min | f32 | -1 | same | [77C8] > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBEA8` | post_cut_hold_count_limit_1 | f32 | 1 | same | **it** > ? | `0x031A6A` post_cut_hold_count |
| `0x0CBEAC` | post_cut_hold_count_limit_2 | f32 | 1.0498 | same | **it** > ? | `0x031A6A` post_cut_hold_count |
| `0x0CBEB0` | post_cut_hold_count_limit_3 | f32 | 1.15 | same | **it** > ? | `0x031A6A` post_cut_hold_count |
| `0x0CBEB4` | post_cut_hold_count_throttle_limit | f32 | 1.5 | same | **it** > [62F8] | `0x031A6A` post_cut_hold_count |
| `0x0CBEB8` | post_cut_hold_count_limit_4 | f32 | 0 | same | **it** > ?<br>**it** > [746C] | `0x031A6A` post_cut_hold_count |
| `0x0CBEBC` | afc_model_sample_period_afc_model_T_value | f32 | 30 | same | [7474] = (**it** / [6624]) | `0x031D88` afc_model_sample_period |
| `0x0CBEC0` | afc_model_front_o2_ohms_low | f32 | 500 | same | ? > **it** | `0x031DB4` afc_model_operating_point |
| `0x0CBEC4` | afc_model_front_o2_ohms_high | f32 | 550 | same | ? > **it** | `0x031DB4` afc_model_operating_point |
| `0x0CBEC8` | afc_target_pole_coeffs_factor | f32 | 1 | same | [74A8] = (**it** * [7488])<br>[74B0] = ((0x03286C() * (1 - (((1 + -**it** * **it**) * ([7488] * [7488])) / (1 + 1)))) * -2) | `0x032042` afc_target_pole_coeffs |
| `0x0CBECC` | afc_lag_filters_afc_lag_1_64_a_smoothing | f32 | 0.015625 | same | [7704] = limit(smooth([76D4], [7704], **it**), 0.5 to 1.5) | `0x03297A` afc_lag_filters |
| `0x0CBED0` | afc_lag_filters_afc_lag_1_128_smoothing | f32 | 0.0078125 | same | [7708] = limit(smooth([76D4], [7708], **it**), 0.5 to 1.5) | `0x03297A` afc_lag_filters |
| `0x0CBED4` | afc_lag_filters_afc_lag_1_64_b_smoothing | f32 | 0.015625 | same | [770C] = limit(smooth([76D4], [770C], **it**), 0.5 to 1.5)<br>returns limit(smooth([76D4], [770C], **it**), 0.5 to 1.5) | `0x03297A` afc_lag_filters |
| `0x0CBED8` | afc_hi_bound_select_step_up | f32 | 8 | same | [7710] = limit(min(([770C] + **it**), min(table 0AC4C0, 1.25)), 0.5 to 1.5)<br>returns 0x074A54() or limit(min(([770C] + **it**), min(table 0AC4C0, 1.25)), 0.5 to 1.5) | `0x032B5E` afc_hi_bound_select |
| `0x0CBEDC` | afc_hi_bound_select_value | f32 | 1.25 | same | [7710] = limit(min(([770C] + 8), min(table 0AC4C0, **it**)), 0.5 to 1.5)<br>returns 0x074A54() or limit(min(([770C] + 8), min(table 0AC4C0, **it**)), 0.5 to 1.5) | `0x032B5E` afc_hi_bound_select |
| `0x0CBEE0` | afc_hi_bound_track_step_up | f32 | 0.25 | same | [7710] = limit(min(limit([7724], ([7710] - **it**) to ([7710] + **it**)), [7730]), 0.5 to 1.5)<br>returns limit(min(limit([7724], ([7710] - **it**) to ([7710] + **it**)), [7730]), 0.5 to 1.5) | `0x0330CA` afc_hi_bound_track |
| `0x0CBEE4` | afc_g1_predicate_transient_multiplier_part_1_limit | f32 | 0 | same | **it** > ([73E0] + [73E4]) | `0x032CE8` afc_g1_predicate |
| `0x0CBEE8` | afc_g1_predicate_coolant_limit_low | f32 | -40 | same | **it** > [6350] | `0x032CE8` afc_g1_predicate |
| `0x0CBEEC` | afc_g1_predicate_coolant_limit_high | f32 | 119 | same | **it** > [6350] | `0x032CE8` afc_g1_predicate |
| `0x0CBEF0` | afc_g1_predicate_start_coolant_limit_low | f32 | -40 | same | **it** > [6354] | `0x032CE8` afc_g1_predicate |
| `0x0CBEF4` | afc_g1_predicate_start_coolant_limit_high | f32 | 119 | same | **it** > [6354] | `0x032CE8` afc_g1_predicate |
| `0x0CBEF8` | afc_g1_predicate_transient_fuel_total_limit_low | f32 | -0.1 | same | [73B4] > **it** | `0x032CE8` afc_g1_predicate |
| `0x0CBEFC` | afc_g1_predicate_transient_fuel_total_limit_high | f32 | 0.05 | same | **it** > [73B4] | `0x032CE8` afc_g1_predicate |
| `0x0CBF00` | afc_lo_bound_afc_correction_limit | f32 | 0.95 | same | [76D4] > **it** | `0x032E28` afc_lo_bound_update |
| `0x0CBF04` | afc_lo_bound_afc_history_ratio_limit_low | f32 | 0.05 | same | **it** > [771C] | `0x032E28` afc_lo_bound_update |
| `0x0CBF08` | afc_lo_bound_afc_history_ratio_limit_high | f32 | 0.9 | same | **it** > [771C] | `0x032E28` afc_lo_bound_update |
| `0x0CBF0C` | afc_g2_predicate_speed_limit | f32 | 0 | same | [65FC] > **it** | `0x032D52` afc_g2_predicate |
| `0x0CBF10` | afc_g2_predicate_intake_air_temp_limit | f32 | 119 | same | **it** > [6364] | `0x032D52` afc_g2_predicate |
| `0x0CBF14` | afc_g2_predicate_rpm_limit_1 | f32 | 10000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF18` | afc_g2_predicate_rpm_limit_2 | f32 | 11000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF1C` | afc_g2_predicate_rpm_limit_3 | f32 | 12000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF20` | afc_g2_predicate_rpm_limit_4 | f32 | 13000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF24` | afc_g2_predicate_afc_correction_limit | f32 | 0 | same | [76D4] > **it** | `0x032D52` afc_g2_predicate |
| `0x0CBF28` | afc_lo_bound_value_low | f32 | 0.75 | same | [7714] = limit(max(max([77AC], **it**), 0.95), 0.5 to 1.5)<br>[7718] = limit((1 + -([771C] * (1 - max([77AC], **it**))) * 0.3), 0.5 to 1.5)<br>[7714] = limit(limit([7718], max([77AC], **it**) to 0.95), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF2C` | afc_lo_bound_afc_lo_bound_start_factor | f32 | 0.3 | same | [7718] = limit((1 + -([771C] * (1 - max([77AC], 0.75))) * **it**), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF30` | afc_lo_bound_track_step_up | f32 | 0.25 | same | [7714] = limit(min(limit([7728], ([7714] - **it**) to ([7714] + **it**)), [7730]), 0.5 to 1.5)<br>returns limit(min(limit([7728], ([7714] - **it**) to ([7714] + **it**)), [7730]), 0.5 to 1.5) | `0x033128` afc_lo_bound_track |
| `0x0CBF34` | afc_lo_bound_ceiling | f32 | 0.95 | same | [7714] = limit(limit([7718], max([77AC], 0.75) to **it**), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF38` | afc_lo_bound_value_high | f32 | 0.95 | same | [7714] = limit(max(max([77AC], 0.75), **it**), 0.5 to 1.5)<br>returns limit(max(max([77AC], 0.75), **it**), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF3C` | cl_target_lambda_min | f32 | 0.85 | same | [77BC] = limit(limit(..., **it** to [7BDC]), 0.75 to 1.25)<br>returns limit(limit(..., **it** to [7BDC]), 0.75 to 1.25) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF44` | cl_lambda_target_and_reference_cl_lambda_target_limited_limit | f32 | 5 | same | **it** > \|[77C4] - [77BC]\| | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF48` | cl_lambda_target_and_reference_air_pump_fuel_limit_high | f32 | 100 | same | **it** > [7BE4] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF4C` | cl_target_lambda_offset | f32 | 0 | same | [77BC] = limit(limit(..., 0.85 to [7BDC]), 0.75 to 1.25)<br>returns limit(limit(..., 0.85 to [7BDC]), 0.75 to 1.25) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF50` | cl_lambda_target_and_reference_cl_target_special_value_floor | f32 | 0.85 | same | [77C0] = limit((([7810] + [7818]) + 1), **it** to 1.2) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF54` | cl_lambda_target_and_reference_cl_target_special_value_ceiling | f32 | 1.2 | same | [77C0] = limit((([7810] + [7818]) + 1), 0.85 to **it**) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF58` | cl_lambda_target_and_reference_cl_lambda_target_limited_floor | f32 | 0.9 | same | [77C4] = limit(([77C4] + 1), **it** to [77BC]) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF5C` | cl_lambda_target_and_reference_cl_lambda_target_limited_step_up | f32 | 1 | same | [77C4] = limit(([77C4] + **it**), 0.9 to [77BC]) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF60` | cl_lambda_target_and_reference_air_pump_rise_mmhg_limit | f32 | 0 | same | **it** > [6574] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF64` | cl_lambda_target_and_reference_air_pump_fuel_limit_low | f32 | 0 | same | **it** > [7BE4] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF68` | cl_lambda_target_and_reference_air_pump_rise_expected_limit | f32 | 0 | same | **it** > [68D0] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF6C` | cl_target_step_on_enable_limit_high | f32 | 1 | same | **it** > ? | `0x033658` cl_target_step_on_enable |
| `0x0CBF70` | cl_target_step_on_enable_coolant_limit | f32 | 140 | same | **it** > [6350] | `0x033658` cl_target_step_on_enable |
| `0x0CBF74` | cl_target_step_on_enable_cl_target_entry_error_limit_low | f32 | -0.02 | same | **it** > [77CC] | `0x033658` cl_target_step_on_enable |
| `0x0CBF78` | cl_target_step_on_enable_cl_target_entry_error_limit_high | f32 | 0.02 | same | **it** > [77CC] | `0x033658` cl_target_step_on_enable |
| `0x0CBF7C` | cl_target_step_on_enable_cl_target_entry_error_number_1 | f32 | 0.0005 | same | ([77CC] - 0.0005 or **it**)<br>max(([77CC] - 0.0005) or ([77CC] - 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBF80` | cl_target_step_on_enable_cl_target_entry_error_step_down_1 | f32 | 0.0005 | same | [77CC] = max(([77CC] - **it**), 0)<br>returns \|[6540] - [77C8]\| or max(([77CC] - **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBF84` | cl_target_step_on_enable_cl_target_entry_error_number_2 | f32 | 0.0005 | same | ([77CC] + 0.0005 or **it**)<br>min(([77CC] + 0.0005) or ([77CC] + 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBF88` | cl_target_step_on_enable_cl_target_entry_error_step_up_1 | f32 | 0.0005 | same | [77CC] = min(([77CC] + **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBF8C` | cl_target_step_on_enable_cl_target_entry_error_number_3 | f32 | 0.0005 | same | ([77CC] - 0.0005 or **it**)<br>max(([77CC] - 0.0005) or ([77CC] - 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBF90` | cl_target_step_on_enable_cl_target_entry_error_step_down_2 | f32 | 0.0005 | same | [77CC] = max(([77CC] - **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBF94` | cl_target_step_on_enable_cl_target_entry_error_number_4 | f32 | 0.0005 | same | ([77CC] + 0.0005 or **it**)<br>min(([77CC] + 0.0005) or ([77CC] + 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBF98` | cl_target_step_on_enable_cl_target_entry_error_step_up_2 | f32 | 0.0005 | same | [77CC] = min(([77CC] + **it**), 0) | `0x033658` cl_target_step_on_enable |
| `0x0CBFA0` | post_lean_target_step_rear_o2_volts_at_pass_limit_1 | f32 | 0.25 | same | **it** > [7834] | `0x033A22` post_lean_target_step_calc |
| `0x0CBFA4` | post_lean_target_step_rear_o2_volts_at_pass_limit_2 | f32 | 0.25 | same | **it** > [7834] | `0x033A22` post_lean_target_step_calc |
| `0x0CBFA8` | post_lean_target_step_post_lean_target_step_now_value_1 | f32 | -0.06 | same | [77D8] = limit(**it**, -0.5 to 0.5) | `0x033A22` post_lean_target_step_calc |
| `0x0CBFAC` | post_lean_target_step_post_lean_target_step_now_step_up | f32 | 0.015 | same | [77D8] = limit(min(([77D8] + **it**), 0), -0.5 to 0.5) | `0x033A22` post_lean_target_step_calc |
| `0x0CBFB0` | post_lean_target_step_post_lean_target_step_now_value_2 | f32 | -0.06 | same | [77D8] = limit(**it**, -0.5 to 0.5)<br>returns limit(**it**, -0.5 to 0.5) | `0x033A22` post_lean_target_step_calc |
| `0x0CBFB4` | post_lean_passes_count_coolant_copy_cl_target_limit | f32 | 70 | same | **it** > [7830] | `0x033AD4` post_lean_passes_count |
| `0x0CBFB8` | cl_target_start_cl_target_constant_a_value | f32 | 0.05 | same | [77E8] = **it** | `0x033278` cl_target_start |
| `0x0CBFBC` | cl_target_vapour_term_cl_target_constant_a_value | f32 | 0.05 | same | [77E8] = **it** | `0x033D1C` cl_target_vapour_term_calc |
| `0x0CBFC0` | cl_target_start_cl_target_constant_b_value | f32 | 0.025 | same | [77EC] = **it** | `0x033278` cl_target_start |
| `0x0CBFC4` | cl_target_vapour_term_smoothing | f32 | 0.125 | same | [77E4] = min(smooth([77E0], [77E4], **it**), [77F0])<br>returns min(smooth([77E0], [77E4], **it**), [77F0]) | `0x033D1C` cl_target_vapour_term_calc |
| `0x0CBFC8` | cl_target_start_cl_target_constant_c_value | f32 | 0.015 | same | [77F0] = **it**<br>[77F0] = **it** or 0.015 | `0x033278` cl_target_start<br>`0x033D1C` cl_target_vapour_term_calc |
| `0x0CBFCC` | cl_target_vapour_term_cl_target_constant_c_value | f32 | 0.015 | same | [77F0] = 0.015 or **it** | `0x033D1C` cl_target_vapour_term_calc |
| `0x0CBFD0` | cl_target_part_zero_rpm_limit_1 | f32 | 10000 | same | **it** > [6624] | `0x033DBE` cl_target_part_zero_update |
| `0x0CBFD4` | cl_target_part_zero_rpm_limit_2 | f32 | 10000 | same | **it** > [6624] | `0x033DBE` cl_target_part_zero_update |
| `0x0CBFD8` | cl_target_part_zero_rpm_limit_3 | f32 | 10000 | same | **it** > [6624] | `0x033DBE` cl_target_part_zero_update |
| `0x0CBFDC` | cl_target_part_zero_rpm_limit_4 | f32 | 10000 | same | **it** > [6624] | `0x033DBE` cl_target_part_zero_update |
| `0x0CBFE0` | cl_target_part_zero_throttle_limit_1 | f32 | 0 | same | **it** > [62F8] | `0x033DBE` cl_target_part_zero_update |
| `0x0CBFE4` | cl_target_part_zero_throttle_limit_2 | f32 | 0 | same | **it** > [62F8] | `0x033DBE` cl_target_part_zero_update |
| `0x0CBFE8` | cl_target_part_zero_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x033DBE` cl_target_part_zero_update |
| `0x0CBFEC` | cl_target_test_part_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x033F9E` cl_target_test_part |
| `0x0CBFF0` | cl_target_test_part_cl_target_term_zero_value | f32 | 0 | same | [77F8] = **it** or 0 | `0x033F9E` cl_target_test_part |
| `0x0CBFF4` | special_exit_speed_limit | f32 | 4 | same | **it** > [65FC] | `0x0340A0` special_exit_blend_term |
| `0x0CBFF8` | special_exit_blend_step_up | f32 | 10 | same | [780C] = min(([780C] + **it**), 1) | `0x0340A0` special_exit_blend_term |
| `0x0CBFFC` | special_exit_blend_step_down | f32 | 10 | same | [780C] = max(([780C] - **it**), 0) | `0x0340A0` special_exit_blend_term |
| `0x0CC000` | cl_handover_error_front_o2_lambda_lag_limit | f32 | 2 | same | **it** > \|([6540] - [77C8]) - 0\| | `0x0342A8` cl_handover_error |
| `0x0CC004` | cl_handover_error_cl_handover_error_left_limit_high | f32 | 20 | same | **it** > [7818] | `0x0342A8` cl_handover_error |
| `0x0CC008` | cl_handover_error_cl_handover_error_left_limit_low | f32 | 0 | same | **it** > [7818] | `0x0342A8` cl_handover_error |
| `0x0CC00C` | cl_handover_error_cl_handover_error_left_step_down | f32 | 1 | same | [7818] = max(([7818] - **it**), 0)<br>[7818] = min(([7818] + **it**), 0)<br>returns \|([6540] - [77C8]) - 0\| or max(([7818] - **it**), 0) | `0x0342A8` cl_handover_error |
| `0x0CC010` | cl_target_zero_addend_store_cl_target_addend_zero_value | f32 | 0 | same | [781C] = **it** or 0 | `0x03439E` cl_target_zero_addend_store |
| `0x0CC014` | ol_delay_window_term_pedal_limit_high | f32 | 200 | same | **it** > [64D8] | `0x0343CE` ol_delay_window_term_update |
| `0x0CC018` | ol_delay_window_term_pedal_limit_low | f32 | 190 | same | **it** > [64D8] | `0x0343CE` ol_delay_window_term_update |
| `0x0CC01C` | ol_delay_window_term_value | f32 | 0 | same | [7820] = **it** or 0 | `0x0343CE` ol_delay_window_term_update |
| `0x0CC020` | afl_learn_airflow_max | f32 | 70 | same | **it** > [788C] | `0x0345A4` learned_fuel_steady_check |
| `0x0CC024` | afl_coolant_from | f32 | 75 | same | **it** > [7888] | `0x034778` learned_fuel_gate |
| `0x0CC028` | afl_coolant_to | f32 | 95 | same | **it** > [7888] | `0x034778` learned_fuel_gate |
| `0x0CC02C` | learned_fuel_gate_afl_gate_load_change_limit | f32 | 0.012 | same | **it** > \|[7890] - 0\| | `0x034778` learned_fuel_gate |
| `0x0CC030` | learned_fuel_gate_limit_low | f32 | -2 | same | ? > **it** | `0x034778` learned_fuel_gate |
| `0x0CC034` | learned_fuel_gate_limit_high | f32 | -1 | same | ? > **it** | `0x034778` learned_fuel_gate |
| `0x0CC040` | learned_fuel_gate_injector_pair_factor_one_limit | f32 | 10000 | same | [7AB4] > **it** | `0x034778` learned_fuel_gate |
| `0x0CC044` | afl_learning_afl_applied_factor_limit | f32 | 0.02 | same | **it** > \|[7878] - ?\| | `0x034884` afl_learning_step |
| `0x0CC048` | afl_learning_limit_1 | f32 | 0.05 | same | **it** > ? | `0x034884` afl_learning_step |
| `0x0CC04C` | afl_learning_limit_2 | f32 | -0.25 | same | a cell = limit((? - 0.001), **it** to 0.25) | `0x034884` afl_learning_step |
| `0x0CC050` | afl_learning_limit_3 | f32 | 0.25 | same | a cell = limit((? - 0.001), -0.25 to **it**) | `0x034884` afl_learning_step |
| `0x0CC054` | afl_learning_limit_4 | f32 | 0.99 | same | **it** > ? | `0x034884` afl_learning_step |
| `0x0CC058` | afl_learning_limit_5 | f32 | 1.01 | same | **it** > ? | `0x034884` afl_learning_step |
| `0x0CC05C` | afl_learn_step | f32 | 0.001 | same | a cell = limit((? - **it**), -0.25 to 0.25) | `0x034884` afl_learning_step |
| `0x0CC060` | afl_applied_value_afl_applied_factor_limit | f32 | 0.02 | same | **it** > \|[7878] - ?\| | `0x034B1C` afl_applied_value_update |
| `0x0CC06C` | afl_applied_value_afl_applied_factor_smoothing | f32 | 0.0156 | same | [7878] = limit(limit(smooth(?, [7878], **it**), -0.25 to 0.25), -0.5 to 0.5)<br>returns limit(limit(smooth(?, [7878], **it**), -0.25 to 0.25), -0.5 to 0.5) | `0x034B1C` afl_applied_value_update |
| `0x0CC070` | afl_airflow_from | f32 | 1.6 | same | **it** > [63C4] | `0x034D52` learned_fuel_cell_choose |
| `0x0CC080` | afl_airflow_to | f32 | 80 | same | **it** > [63C4] | `0x034D52` learned_fuel_cell_choose |
| `0x0CC084` | afc_lag_window_counter_afc_lag_1_128_limit_low | f32 | 0.95 | same | [7708] > **it** | `0x034C54` afc_lag_window_counter |
| `0x0CC088` | afc_lag_window_counter_afc_lag_1_128_limit_high | f32 | 1.05 | same | **it** > [7708] | `0x034C54` afc_lag_window_counter |
| `0x0CC08C` | afl_start_wait_start_coolant_limit | f32 | 35 | same | **it** > [6354] | `0x034CC8` afl_start_wait_check |
| `0x0CC090` | afl_wait_after_change_pulse_rule_copy_limit | f32 | 0 | same | **it** > [7874] | `0x034CEE` afl_wait_after_change |
| `0x0CC094` | rear_trim_enable_rear_trim_gate_rpm_limit | f32 | 6000 | same | **it** > [7914] | `0x034F94` rear_trim_enable_check |
| `0x0CC098` | rear_trim_enable_limit_low | f32 | 0.895 | same | **it** > ? | `0x034F94` rear_trim_enable_check |
| `0x0CC09C` | rear_trim_enable_limit_high | f32 | 1.036 | same | **it** > ? | `0x034F94` rear_trim_enable_check |
| `0x0CC0A0` | rear_trim_enable_rear_trim_gate_load_limit | f32 | 0.15 | same | **it** > [7918] | `0x034F94` rear_trim_enable_check |
| `0x0CC0A4` | rear_trim_enable_rear_trim_gate_coolant_limit | f32 | -40 | same | **it** > [791C] | `0x034F94` rear_trim_enable_check |
| `0x0CC0A8` | ctl7904_init_tail_ctl7904_centre_rec_limit_3 | f32 | -0.01 | same | **it** > [318C] | `0x034F28` ctl7904_init_tail |
| `0x0CC0AC` | ctl7904_init_tail_ctl7904_centre_rec_limit_4 | f32 | 0.01 | same | **it** > [318C] | `0x034F28` ctl7904_init_tail |
| `0x0CC0B0` | ctl7904_init_tail_divisor | f32 | -0.001 | same | [7908] = ([7904] / **it**)<br>[7908] = ([318C] / **it**) or (? / **it**)<br>[78C8] = **it** | `0x034F28` ctl7904_init_tail<br>`0x034F94` rear_trim_enable_check<br>`0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC0B4` | ctl7904_init_tail_rear_trim_to_cl_target_value | f32 | -0.01 | same | [7904] = ((**it** / 1) + [318C])<br>[7944] = ((**it** / 1) + ((0.004 / -1) + -0.024)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0CC0B8` | ctl7904_filter_start_rear_trim_kept_copy_value | f32 | 0.01 | same | [7944] = ((**it** / 1) + ((-0.01 / -1) + 0.028))<br>returns ((**it** / 1) + ((-0.01 / -1) + 0.028))<br>(-0.01 or 0 or **it** / 1) | `0x035E88` ctl7904_filter_start<br>`0x034F28` ctl7904_init_tail |
| `0x0CC0BC` | ctl7904_init_tail_rear_trim_to_cl_target_divisor | f32 | 1 | same | [7904] = ((-0.01 / **it**) + [318C])<br>[7944] = ((0.01 / **it**) + ((-0.01 / -1) + 0.028))<br>[7944] = ((-0.01 / **it**) + ((0.004 / -1) + -0.024)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0CC0C0` | ctl7904_filter_start_ctl7904_centre_rec_divisor | f32 | -1 | same | [318C] = ((-0.01 / **it**) + 0.028)<br>[7944] = ((0.01 / 1) + ((-0.01 / **it**) + 0.028))<br>[318C] = ((0.004 / **it**) + -0.024) | `0x035E88` ctl7904_filter_start |
| `0x0CC0C4` | ctl7904_rear_volt_lag_rear_o2_volts_lag_for_side_smoothing | f32 | 0.25 | same | [78B4] = smooth([43FC], [78B4], **it**)<br>returns smooth([43FC], [78B4], **it**) | `0x0351FA` ctl7904_rear_volt_lag |
| `0x0CC0C8` | ctl7904_rear_target_lag_rear_target_offset_by_speed_smoothing_1 | f32 | 0 | same | limit(smooth((0.7 + [78AC]), [78B8], 0.1), **it** to 1) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0CC` | ctl7904_rear_target_lag_rear_target_offset_by_speed_smoothing_2 | f32 | 1 | same | limit(smooth((0.7 + [78AC]), [78B8], 0.1), 0 to **it**) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0D0` | ctl7904_init_rear_o2_target_smoothed_value | f32 | 0.7 | same | [78B8] = **it**<br>(**it** + [78AC])<br>smooth((**it** + [78AC]), [78B8], 0.1) | `0x034EC8` ctl7904_init<br>`0x035218` ctl7904_rear_target_lag |
| `0x0CC0D4` | ctl7904_rear_target_lag_rear_o2_target_smoothed_smoothing | f32 | 0.1 | same | [78B8] = smooth([7924], [78B8], **it**)<br>returns smooth([7924], [78B8], **it**) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0D8` | ctl7904_rear_target_lag_rear_target_offset_by_speed_smoothing_3 | f32 | 0.1 | same | smooth((0.7 + [78AC]), [78B8], **it**)<br>limit(smooth((0.7 + [78AC]), [78B8], **it**), 0 to 1) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0DC` | ctl7904_offset_by_speed_rear_target_offset_by_speed_value | f32 | 0 | same | [78AC] = **it** | `0x03528A` ctl7904_offset_by_speed |
| `0x0CC0E0` | ctl7904_offset_by_speed_limit_low | f32 | 10 | same | [65FC] > **it** | `0x03528A` ctl7904_offset_by_speed |
| `0x0CC0E4` | ctl7904_offset_by_speed_limit_high | f32 | 30 | same | [65FC] > **it** | `0x03528A` ctl7904_offset_by_speed |
| `0x0CC0E8` | rear_o2_side_compare_rear_o2_target_smoothed_margin | f32 | 0.0048 | same | ([78B8] - **it**) > [78B4] | `0x0352DE` rear_o2_side_compare |
| `0x0CC0EC` | rear_o2_step_direction_value_1 | f32 | 0.995 | same | [78BC] = **it** | `0x035340` rear_o2_step_direction |
| `0x0CC0F0` | rear_o2_step_direction_value_2 | f32 | 0.98 | same | [78BC] = **it** | `0x035340` rear_o2_step_direction |
| `0x0CC0F4` | rear_o2_step_direction_value_3 | f32 | 0.98 | same | [78BC] = **it** | `0x035340` rear_o2_step_direction |
| `0x0CC0F8` | rear_o2_step_direction_value_4 | f32 | 0.98 | same | [78BC] = **it** | `0x035340` rear_o2_step_direction |
| `0x0CC0FC` | ctl7904_gain_and_window_select_factor_low | f32 | -1.25 | same | [78C4] = ((**it** * table 0AC558) * table 0AC56C) | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC100` | ctl7904_gain_and_window_select_factor_high | f32 | 0 | same | [78C4] = ((**it** * table 0AC580) * table 0AC594) | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC104` | ctl7904_gain_and_window_select_value_low | f32 | -0.001 | same | [78C8] = **it** | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC108` | ctl7904_gain_and_window_select_value_high | f32 | 0.07 | same | [78D8] = **it** or 0 | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC10C` | rear_trim_controller_smoothing | f32 | 0.25 | same | [78EC] = smooth([78E4], [78E8], **it**) | `0x0355B8` rear_trim_controller |
| `0x0CC110` | learn_7904_limit_7958_A | f32 | 25 | same | **it** > [7958] | `0x0358A0` rear_trim_learn_permit |
| `0x0CC114` | learn_7904_limit_7958_B | f32 | 8 | same | **it** > [7958] | `0x0358A0` rear_trim_learn_permit |
| `0x0CC118` | learn_7904_limit_7954 | f32 | 70 | same | **it** > [7954] | `0x0358A0` rear_trim_learn_permit |
| `0x0CC11C` | learn_7904_limit_change | f32 | 0.06 | same | **it** > ? | `0x0358A0` rear_trim_learn_permit |
| `0x0CC120` | learn_7904_limit_7960 | f32 | 0.02 | same | **it** > [7960] | `0x0358A0` rear_trim_learn_permit |
| `0x0CC124` | learn_7904_rpm_low | f32 | 1000 | same | **it** > [7964] | `0x0358A0` rear_trim_learn_permit |
| `0x0CC128` | learn_7904_rpm_high | f32 | 3000 | same | **it** > [7964] | `0x0358A0` rear_trim_learn_permit |
| `0x0CC12C` | learn_7904_rpm_change | f32 | 300 | same | **it** > [7968] | `0x0358A0` rear_trim_learn_permit |
| `0x0CC130` | rear_trim_filter_and_vote_rear_learn_airflow_limit | f32 | 8 | same | **it** > [7958] | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC134` | rear_trim_filter_and_vote_rear_trim_kept_copy_limit_1 | f32 | 0 | same | **it** > ([7944] - [318C]) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC138` | rear_trim_filter_and_vote_rear_trim_kept_copy_limit_2 | f32 | 0 | same | **it** > ([7944] - [318C]) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC13C` | rear_trim_filter_and_vote_ctl7904_centre_rec_number_1 | f32 | -0.06 | same | max(([318C] - 0.0005), **it**) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC140` | rear_trim_filter_and_vote_ctl7904_centre_rec_argument | f32 | 0.06 | same | argument f4 of 0x035F48: [318C] or min(([318C] + 0.0005), **it**)<br>min(([318C] + 0.0005), **it**) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC144` | rear_trim_filter_and_vote_ctl7904_centre_rec_step_up_1 | f32 | 0.0005 | same | argument f4 of 0x035F48: [318C] or min(([318C] + **it**), 0.06)<br>([318C] + **it**)<br>min(([318C] + **it**), 0.06) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC148` | rear_trim_filter_and_vote_rear_learn_band_low_margin | f32 | 0 | same | ([797C] + **it**) > [7944] | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC14C` | rear_trim_filter_and_vote_rear_learn_band_high_margin | f32 | 0 | same | ([7980] + **it**) > [7944] | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC150` | rear_trim_filter_and_vote_ctl7904_centre_rec_step_up_2 | f32 | 0.0005 | same | ([318C] + **it**)<br>min(([318C] + **it**), 0.05)<br>([318C] - **it**) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC154` | rear_trim_filter_and_vote_ctl7904_centre_rec_number_2 | f32 | -0.05 | same | max(([318C] - 0.0005), **it**)<br>limit(([318C] + 0.0005), **it** to 0) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC158` | rear_trim_filter_and_vote_ctl7904_centre_rec_number_3 | f32 | 0.05 | same | min(([318C] + 0.0005), **it**)<br>limit(([318C] - 0.0005), 0 to **it**) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC15C` | rear_trim_filter_and_vote_ctl7904_centre_rec_step_up_3 | f32 | 0.0005 | same | ([318C] + **it**)<br>limit(([318C] + **it**), -0.05 to 0) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC160` | rear_trim_filter_and_vote_ctl7904_centre_rec_step_down | f32 | 0.0005 | same | ([318C] - **it**)<br>limit(([318C] - **it**), 0 to 0.05) | `0x0359A4` rear_trim_filter_and_vote |
| `0x0CC164` | rear_trim_learn_rear_trim_kept_copy_limit | f32 | 10 | same | **it** > [7944] | `0x035DE4` rear_trim_learn_step |
| `0x0CC168` | rear_trim_far_off_count_rear_trim_kept_copy_limit | f32 | -1 | same | [7944] > **it** | `0x035E2C` rear_trim_far_off_count |
| `0x0CC5F0` | start_history_clear_battery_limit | f32 | 11 | same | **it** > [4130] | `0x02F768` start_history_clear |
| Address | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|
| `0x0C472C` | u8 | 3 | same | [7244] >= **it** | `0x02EB02` eeprom_writeback_pass |
| `0x0C5054` | f32 | 0.028 | same | **it** > [318C]<br>[318C] = ((-0.01 / -1) + **it**)<br>[7944] = ((0.01 / 1) + ((-0.01 / -1) + **it**)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0C505C` | f32 | -0.01 | same | [318C] = ((**it** / -1) + 0.028)<br>[7944] = ((0.01 / 1) + ((**it** / -1) + 0.028))<br>returns ((0.01 / 1) + ((**it** / -1) + 0.028)) | `0x035E88` ctl7904_filter_start |
| `0x0C5060` | f32 | -0.024 | same | **it** > [318C]<br>[318C] = ((0.004 / -1) + **it**)<br>[7944] = ((-0.01 / 1) + ((0.004 / -1) + **it**)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0C5068` | f32 | 0.004 | same | [318C] = ((**it** / -1) + -0.024)<br>[7944] = ((-0.01 / 1) + ((**it** / -1) + -0.024)) | `0x035E88` ctl7904_filter_start |
| `0x0C5298` | f32 | 0 | same | [76D8] = ((? + ?) + **it**) | `0x032204` ptr_table_state_block_update_0x032204 |
| `0x0CBBD0` | u8 | 255 | same | [3168] >= **it** | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBBD1` | u8 | 255 | same | [3168] >= **it** | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBBD2` | u8 | 0 | same | **it** = 90 | `0x02FFE0` ffb_sum_and_clamp |
| `0x0CBBD3` | u8 | 1 | same | [7368] = **it** | `0x0304BE` post_start_addend_7354 |
| `0x0CBBD4` | u8 | 0 | same | **it** = 1<br>returns **it** | `0x0312BC` load_or_pressure_for_wall_model |
| `0x0CBBD5` | u8 | 3 | same | [7C9A] >= **it** | `0x0312DE` transient_rate_and_follower |
| `0x0CBBD6` | u8 | 4 | same | [745B] >= **it**<br>[745C] >= **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBBD8` | u8 | 0 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_7464 |
| `0x0CBBD9` | u8 | 6 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_7464 |
| `0x0CBBDA` | u8 | 12 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_7464 |
| `0x0CBBDB` | u8 | 18 | same | [65F0] = **it** | `0x031A6A` post_cut_hold_7464 |
| `0x0CBBDC` | u8 | 2 | same | [7C9A] >= **it** | `0x031A6A` post_cut_hold_7464 |
| `0x0CBBDD` | u8 | 63 | same | [7468] >= **it** | `0x031A6A` post_cut_hold_7464 |
| `0x0CBBDE` | u8 | 144 | same | [7464] = **it** | `0x031A6A` post_cut_hold_7464 |
| `0x0CBBDF` | u8 | 0 | same | **it** = 1 | `0x032204` ptr_table_state_block_update_0x032204 |
| `0x0CBBE0` | u8 | 1 | same | [77B6] = **it** | `0x032B5E` afc_hi_bound_select |
| `0x0CBBE1` | u8 | 20 | same | **it** or (**it** + -1) or (**it** or (**it** + -1) + -1) > 0 | `0x032E28` afc_lo_bound_update |
| `0x0CBBE2` | u8 | 0 | same | **it** = -1 | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBBE3` | u8 | 255 | same | **it** = -1 | `0x033FCE` cl_target_warmup_limit_7800 |
| `0x0CBBE4` | u8 | 128 | same | [78A7] >= **it** | `0x0345A4` afl_enable_conjunctions_78A3_7883 |
| `0x0CBBE5` | u8 | 128 | same | [78A8] >= **it** | `0x0345A4` afl_enable_conjunctions_78A3_7883 |
| `0x0CBBE6` | u8 | 78 | same | [789C] >= **it** | `0x034778` afl_gate_7884 |
| `0x0CBBE7` | u8 | 63 | same | [78A9] >= **it** | `0x034884` afl_learning_step |
| `0x0CBBE8` | u8 | 40 | same | [7881] >= **it**<br>[7881] = **it** | `0x034884` afl_learning_step |
| `0x0CBBE9` | u8 | 16 | same | [7881] >= **it**<br>[7881] = **it** | `0x034884` afl_learning_step |
| `0x0CBBEA` | u8 | 113 | same | [7882] >= 113 or **it** | `0x034884` afl_learning_step |
| `0x0CBBEB` | u8 | 144 | same | [7882] >= **it** | `0x034884` afl_learning_step |
| `0x0CBBEC` | u8 | 113 | same | [7882] >= **it** or 113 | `0x034884` afl_learning_step |
| `0x0CBBED` | u8 | 144 | same | [7882] >= **it** | `0x034884` afl_learning_step |
| `0x0CBBEE` | u8 | 20 | same | [789E] >= **it** | `0x034C54` afc_lag_window_counter |
| `0x0CBBEF` | u8 | 1 | same | [7986] >= **it** | `0x03580C` ctl7904_periodic_learn_gate |
| `0x0CBBF0` | u8 | 1 | same | [794E] >= **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBBF1` | u8 | 1 | same | [794F] >= **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBC1C` | u16 | 63 | same | [72C4] >= **it** | `0x02F768` start_history_clear |
| `0x0CBC1E` | u16 | 500 | same | [72C6] >= **it** | `0x02F57E` |
| `0x0CBC20` | u16 | 65535 | same | [3164] >= **it** | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBC22` | u16 | 65535 | same | [7304] >= **it** | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBC24` | u16 | 65535 | same | [7304] >= **it** | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBC26` | u16 | 875 | same | [67EC] >= **it** | `0x030C38` transient_residual_writer |
| `0x0CBC28` | u16 | 13 | same | [67EC] >= **it** | `0x03110C` transient_multiplier_seed_decay |
| `0x0CBC2A` | u16 | 25 | same | [7404] = 625 or **it** | `0x030C38` transient_residual_writer |
| `0x0CBC2C` | u16 | 625 | same | [7404] = **it** or 25 | `0x030C38` transient_residual_writer |
| `0x0CBC2E` | u16 | 1250 | same | [77B0] = **it** | `0x032CE8` afc_g1_predicate |
| `0x0CBC30` | u16 | 0 | same | [77B2] = **it** | `0x032D52` afc_g2_predicate |
| `0x0CBC32` | u16 | 65535 | same | [785C] >= **it** | `0x033460` cl_lambda_target_and_reference |
| `0x0CBC34` | u16 | 65535 | same | [785E] >= **it** | `0x033460` cl_lambda_target_and_reference |
| `0x0CBC36` | u16 | 0 | same | [7858] > **it**<br>[785A] > **it** | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBC38` | u16 | 0 | same | [7856] >= **it** | `0x033380` post_lean_task_wrapper |
| `0x0CBC3A` | u16 | 654 | same | (table 0ACE54 + [7824]) > **it**<br>[7824] = **it** or (table 0ACE54 + [7824]) or 2188 | `0x033AD4` post_lean_counter_7824 |
| `0x0CBC3C` | u16 | 2188 | same | (table 0ACE60 + [7824]) > **it**<br>[7824] = 654 or (table 0ACE54 + [7824]) or **it** | `0x033AD4` post_lean_counter_7824 |
| `0x0CBC3E` | u16 | 0 | same | [7860] >= **it** | `0x033DBE` write_77F4_always_0 |
| `0x0CBC40` | u16 | 29 | same | [7898] >= **it** | `0x034778` afl_gate_7884 |
| `0x0CBC42` | u16 | 88 | same | [7898] >= **it** or 244<br>[7880] = ? | `0x034CC8` afl_start_delay_over_7880 |
| `0x0CBC44` | u16 | 244 | same | [7898] >= 88 or **it** | `0x034CC8` afl_start_delay_over_7880 |
| `0x0CBC46` | u16 | 0 | same | [787C] = **it** | `0x034CEE` afl_wait_after_change_787C |
| `0x0CBC48` | u16 | 0 | same | ? >= **it** | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CBC4A` | u16 | 20 | same | [7984] >= **it** | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CBC4C` | u16 | 31 | same | [7988] >= **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBC4E` | u16 | 357 | same | [794C] >= **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBC50` | u16 | 668 | same | [794C] >= **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBC52` | u16 | 357 | same | [794C] >= **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBC54` | u16 | 668 | same | [794C] >= **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBC56` | u16 | 156 | same | [794A] >= **it**<br>[794A] = **it** | `0x0359A4` filter_vote_step_318C |
| `0x0CBC58` | u16 | 255 | same | [7948] >= **it** | `0x035E2C` ctl7904_far_off_count_7948 |
| `0x0CBDB8` | f32 | 200 | same | [6624] > ([72A8] - **it**) | `0x02EF56` crank_flag_726C |
| `0x0CBDBC` | f32 | 0 | same | **it** > [64D8] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDC0` | f32 | 0 | same | **it** > [64D8] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDC4` | f32 | 0 | same | **it** > [62F8] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDC8` | f32 | 0 | same | **it** > [62F8] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDCC` | f32 | 1000 | same | **it** > [9168] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDD0` | f32 | 1000 | same | **it** > [9168] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDD4` | f32 | 1000 | same | **it** > [9164] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDD8` | f32 | 1000 | same | **it** > [9164] | `0x02F2D8` injection_angle_term_7278 |
| `0x0CBDDC` | f32 | 800 | same | [6624] > **it** | `0x02F57E` |
| `0x0CBDE0` | f32 | 0.5 | same | [72EC] = smooth([72F0], [72EC], **it**)<br>returns smooth([72F0], [72EC], **it**) | `0x02FAA6` |
| `0x0CBDE4` | f32 | 0.3 | same | [72F4] = max(([72F4] - 0.023), **it**) | `0x02FB96` long_crank_fuel_reduction_72F4 |
| `0x0CBDE8` | f32 | 0.023 | same | [72F4] = max(([72F4] - **it**), 0.3) | `0x02FB96` long_crank_fuel_reduction_72F4 |
| `0x0CBDEC` | f32 | 118 | same | **it** > [6350] | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBDF0` | f32 | 119 | same | **it** > [6350] | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBDF4` | f32 | 0 | same | [7300] = **it** | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBDF8` | f32 | 0 | same | [7300] = min(([7300] + 0), **it**) | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBDFC` | f32 | 0 | same | [7300] = min(([7300] + **it**), 0) | `0x02FDE0` test_mode_cranking_addend_7300 |
| `0x0CBE00` | f32 | 0.65 | same | [730C] = limit((... * [7340]), 0 to 32)<br>[7310] = limit((((... + [7B44]) + [7A78]) * [7340]), 0 to 32)<br>[7314] = limit((((... + [7B48]) + [7A7C]) * [7340]), 0 to 32) | `0x02FFE0` ffb_sum_and_clamp |
| `0x0CBE04` | f32 | 0.52 | same | min(([798C] + [7A20]), **it**)<br>max(min(([798C] + [7A20]), **it**), (min(([73A4] + [7BE4]), 0.65) + ([7354] + [7374])))<br>(([7BCC] + [7BA8]) + max(min(([798C] + [7A20]), **it**), (min(([73A4] + [7BE4]), 0.65) + ([7354] + [7374])))) | `0x02FFE0` ffb_sum_and_clamp |
| `0x0CBE08` | f32 | 300 | same | [733C] = **it** or 0 | `0x02FF8E` set_pulse_lower_clamp |
| `0x0CBE10` | f32 | 119 | same | **it** > [6354] | `0x0304BE` post_start_addend_7354 |
| `0x0CBE14` | f32 | 10000 | same | ([895C] + **it**) > [6624] | `0x0304BE` post_start_addend_7354 |
| `0x0CBE18` | f32 | 1 | same | [7388] = **it** | `0x03082E` post_start_addend_7374 |
| `0x0CBE1C` | f32 | 1 | same | [738C] = **it** | `0x03082E` post_start_addend_7374 |
| `0x0CBE20` | f32 | 0.02 | same | [73F4] = ((([73D8] * **it**) * [742C]) * [73E8]) | `0x030F02` |
| `0x0CBE24` | f32 | 0.3 | same | ([73D8] * **it**)<br>(([73D8] * **it**) * [7430])<br>((([73D8] * 0.02) * [742C]) or (([73D8] * **it**) * [7430]) or ([73D8] * **it**) * ?) | `0x030F02` |
| `0x0CBE28` | f32 | 0 | same | [73F8] = ((table 0ACD0C * ([73DC] * **it**)) * [73E8])<br>returns ((table 0ACD0C * ([73DC] * **it**)) * [73E8]) | `0x030F02` |
| `0x0CBE2C` | f32 | 0 | same | ([73DC] * **it**)<br>((table 0ACD0C * ([73DC] * 0)) or table 0ACD20 * [73E8] or ([73DC] * **it**)) | `0x030F02` |
| `0x0CBE30` | f32 | 10 | same | **it** > ([7408] - [7410])<br>[73EC] = **it** or 0 or -10 or ([7408] - [7410]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE34` | f32 | -10 | same | **it** > ([7408] - [7410])<br>[73EC] = 10 or 0 or **it** or ([7408] - [7410]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE38` | f32 | 0.014 | same | [73D0] = [740C] or smooth([73B0], [73D0], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE3C` | f32 | 0.08 | same | smooth([73B0], [73D0], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE40` | f32 | 0.014 | same | [73D4] = [740C] or smooth([73B0], [73D4], **it**)<br>returns [740C] or smooth([73B0], [73D4], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE44` | f32 | 0.015 | same | smooth([73B0], [73D4], **it**) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE48` | f32 | 0.05 | same | **it** > ([73B0] - [73D0]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE4C` | f32 | -0.05 | same | **it** > ([73B0] - [73D0]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE50` | f32 | 0 | same | **it** > ([73B0] - [73D4]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE54` | f32 | 0 | same | **it** > ([73B0] - [73D4]) | `0x0312DE` transient_rate_and_follower |
| `0x0CBE58` | f32 | -19.5 | same | **it** > [73EC] | `0x0312DE` transient_rate_and_follower |
| `0x0CBE5C` | f32 | 0.975 | same | **it** > [73EC] | `0x0312DE` transient_rate_and_follower |
| `0x0CBE60` | f32 | 1 | same | [73FC] = **it** | `0x03110C` transient_multiplier_seed_decay |
| `0x0CBE64` | f32 | -15 | same | **it** > [6350] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE68` | f32 | 570 | same | ([6898] - [620C]) > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE6C` | f32 | 580 | same | ([6898] - [620C]) > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE70` | f32 | 1000 | same | [6624] > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE74` | f32 | 1100 | same | [6624] > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBE78` | f32 | 0.11 | same | **it** > [7BA8] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE7C` | f32 | -0.03 | same | **it** > [77DC] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE80` | f32 | 0 | same | **it** > [77DC] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE84` | f32 | -5 | same | **it** > [7800] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE88` | f32 | 5 | same | **it** > [7800] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE8C` | f32 | 0.5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE90` | f32 | 0.5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE94` | f32 | 5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBE98` | f32 | 5 | same | **it** > [77C0] | `0x03161E` closed_loop_permission_writer |
| `0x0CBEA0` | f32 | 20 | same | (table 0AD458 - **it**) > [620C] | `0x03161E` closed_loop_permission_writer |
| `0x0CBEA4` | f32 | -1 | same | [77C8] > **it** | `0x03161E` closed_loop_permission_writer |
| `0x0CBEA8` | f32 | 1 | same | **it** > ? | `0x031A6A` post_cut_hold_7464 |
| `0x0CBEAC` | f32 | 1.0498 | same | **it** > ? | `0x031A6A` post_cut_hold_7464 |
| `0x0CBEB0` | f32 | 1.15 | same | **it** > ? | `0x031A6A` post_cut_hold_7464 |
| `0x0CBEB4` | f32 | 1.5 | same | **it** > [62F8] | `0x031A6A` post_cut_hold_7464 |
| `0x0CBEB8` | f32 | 0 | same | **it** > ?<br>**it** > [746C] | `0x031A6A` post_cut_hold_7464 |
| `0x0CBEBC` | f32 | 30 | same | [7474] = (**it** / [6624]) | `0x031D88` afc_model_sample_period |
| `0x0CBEC0` | f32 | 500 | same | ? > **it** | `0x031DB4` afc_model_operating_point |
| `0x0CBEC4` | f32 | 550 | same | ? > **it** | `0x031DB4` afc_model_operating_point |
| `0x0CBEC8` | f32 | 1 | same | [74A8] = (**it** * [7488])<br>[74B0] = ((0x03286C() * (1 - (((1 + -**it** * **it**) * ([7488] * [7488])) / (1 + 1)))) * -2) | `0x032042` afc_target_pole_coeffs |
| `0x0CBECC` | f32 | 0.015625 | same | [7704] = limit(smooth([76D4], [7704], **it**), 0.5 to 1.5) | `0x03297A` afc_lag_filters |
| `0x0CBED0` | f32 | 0.0078125 | same | [7708] = limit(smooth([76D4], [7708], **it**), 0.5 to 1.5) | `0x03297A` afc_lag_filters |
| `0x0CBED4` | f32 | 0.015625 | same | [770C] = limit(smooth([76D4], [770C], **it**), 0.5 to 1.5)<br>returns limit(smooth([76D4], [770C], **it**), 0.5 to 1.5) | `0x03297A` afc_lag_filters |
| `0x0CBED8` | f32 | 8 | same | [7710] = limit(min(([770C] + **it**), min(table 0AC4C0, 1.25)), 0.5 to 1.5)<br>returns 0x074A54() or limit(min(([770C] + **it**), min(table 0AC4C0, 1.25)), 0.5 to 1.5) | `0x032B5E` afc_hi_bound_select |
| `0x0CBEDC` | f32 | 1.25 | same | [7710] = limit(min(([770C] + 8), min(table 0AC4C0, **it**)), 0.5 to 1.5)<br>returns 0x074A54() or limit(min(([770C] + 8), min(table 0AC4C0, **it**)), 0.5 to 1.5) | `0x032B5E` afc_hi_bound_select |
| `0x0CBEE0` | f32 | 0.25 | same | [7710] = limit(min(limit([7724], ([7710] - **it**) to ([7710] + **it**)), [7730]), 0.5 to 1.5)<br>returns limit(min(limit([7724], ([7710] - **it**) to ([7710] + **it**)), [7730]), 0.5 to 1.5) | `0x0330CA` afc_hi_bound_track |
| `0x0CBEE4` | f32 | 0 | same | **it** > ([73E0] + [73E4]) | `0x032CE8` afc_g1_predicate |
| `0x0CBEE8` | f32 | -40 | same | **it** > [6350] | `0x032CE8` afc_g1_predicate |
| `0x0CBEEC` | f32 | 119 | same | **it** > [6350] | `0x032CE8` afc_g1_predicate |
| `0x0CBEF0` | f32 | -40 | same | **it** > [6354] | `0x032CE8` afc_g1_predicate |
| `0x0CBEF4` | f32 | 119 | same | **it** > [6354] | `0x032CE8` afc_g1_predicate |
| `0x0CBEF8` | f32 | -0.1 | same | [73B4] > **it** | `0x032CE8` afc_g1_predicate |
| `0x0CBEFC` | f32 | 0.05 | same | **it** > [73B4] | `0x032CE8` afc_g1_predicate |
| `0x0CBF00` | f32 | 0.95 | same | [76D4] > **it** | `0x032E28` afc_lo_bound_update |
| `0x0CBF04` | f32 | 0.05 | same | **it** > [771C] | `0x032E28` afc_lo_bound_update |
| `0x0CBF08` | f32 | 0.9 | same | **it** > [771C] | `0x032E28` afc_lo_bound_update |
| `0x0CBF0C` | f32 | 0 | same | [65FC] > **it** | `0x032D52` afc_g2_predicate |
| `0x0CBF10` | f32 | 119 | same | **it** > [6364] | `0x032D52` afc_g2_predicate |
| `0x0CBF14` | f32 | 10000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF18` | f32 | 11000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF1C` | f32 | 12000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF20` | f32 | 13000 | same | **it** > [6624] | `0x032D52` afc_g2_predicate |
| `0x0CBF24` | f32 | 0 | same | [76D4] > **it** | `0x032D52` afc_g2_predicate |
| `0x0CBF28` | f32 | 0.75 | same | [7714] = limit(max(max([77AC], **it**), 0.95), 0.5 to 1.5)<br>[7718] = limit((1 + -([771C] * (1 - max([77AC], **it**))) * 0.3), 0.5 to 1.5)<br>[7714] = limit(limit([7718], max([77AC], **it**) to 0.95), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF2C` | f32 | 0.3 | same | [7718] = limit((1 + -([771C] * (1 - max([77AC], 0.75))) * **it**), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF30` | f32 | 0.25 | same | [7714] = limit(min(limit([7728], ([7714] - **it**) to ([7714] + **it**)), [7730]), 0.5 to 1.5)<br>returns limit(min(limit([7728], ([7714] - **it**) to ([7714] + **it**)), [7730]), 0.5 to 1.5) | `0x033128` afc_lo_bound_track |
| `0x0CBF34` | f32 | 0.95 | same | [7714] = limit(limit([7718], max([77AC], 0.75) to **it**), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF38` | f32 | 0.95 | same | [7714] = limit(max(max([77AC], 0.75), **it**), 0.5 to 1.5)<br>returns limit(max(max([77AC], 0.75), **it**), 0.5 to 1.5) | `0x032E28` afc_lo_bound_update |
| `0x0CBF3C` | f32 | 0.85 | same | [77BC] = limit(limit(..., **it** to [7BDC]), 0.75 to 1.25)<br>returns limit(limit(..., **it** to [7BDC]), 0.75 to 1.25) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF44` | f32 | 5 | same | **it** > \|[77C4] - [77BC]\| | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF48` | f32 | 100 | same | **it** > [7BE4] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF4C` | f32 | 0 | same | [77BC] = limit(limit(..., 0.85 to [7BDC]), 0.75 to 1.25)<br>returns limit(limit(..., 0.85 to [7BDC]), 0.75 to 1.25) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF50` | f32 | 0.85 | same | [77C0] = limit((([7810] + [7818]) + 1), **it** to 1.2) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF54` | f32 | 1.2 | same | [77C0] = limit((([7810] + [7818]) + 1), 0.85 to **it**) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF58` | f32 | 0.9 | same | [77C4] = limit(([77C4] + 1), **it** to [77BC]) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF5C` | f32 | 1 | same | [77C4] = limit(([77C4] + **it**), 0.9 to [77BC]) | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF60` | f32 | 0 | same | **it** > [6574] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF64` | f32 | 0 | same | **it** > [7BE4] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF68` | f32 | 0 | same | **it** > [68D0] | `0x033460` cl_lambda_target_and_reference |
| `0x0CBF6C` | f32 | 1 | same | **it** > ? | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF70` | f32 | 140 | same | **it** > [6350] | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF74` | f32 | -0.02 | same | **it** > [77CC] | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF78` | f32 | 0.02 | same | **it** > [77CC] | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF7C` | f32 | 0.0005 | same | ([77CC] - 0.0005 or **it**)<br>max(([77CC] - 0.0005) or ([77CC] - 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF80` | f32 | 0.0005 | same | [77CC] = max(([77CC] - **it**), 0)<br>returns \|[6540] - [77C8]\| or max(([77CC] - **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF84` | f32 | 0.0005 | same | ([77CC] + 0.0005 or **it**)<br>min(([77CC] + 0.0005) or ([77CC] + 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF88` | f32 | 0.0005 | same | [77CC] = min(([77CC] + **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF8C` | f32 | 0.0005 | same | ([77CC] - 0.0005 or **it**)<br>max(([77CC] - 0.0005) or ([77CC] - 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF90` | f32 | 0.0005 | same | [77CC] = max(([77CC] - **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF94` | f32 | 0.0005 | same | ([77CC] + 0.0005 or **it**)<br>min(([77CC] + 0.0005) or ([77CC] + 0.0005 or **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBF98` | f32 | 0.0005 | same | [77CC] = min(([77CC] + **it**), 0) | `0x033658` cl_target_step_on_enable_77CC |
| `0x0CBFA0` | f32 | 0.25 | same | **it** > [7834] | `0x033A22` post_lean_step_77D8 |
| `0x0CBFA4` | f32 | 0.25 | same | **it** > [7834] | `0x033A22` post_lean_step_77D8 |
| `0x0CBFA8` | f32 | -0.06 | same | [77D8] = limit(**it**, -0.5 to 0.5) | `0x033A22` post_lean_step_77D8 |
| `0x0CBFAC` | f32 | 0.015 | same | [77D8] = limit(min(([77D8] + **it**), 0), -0.5 to 0.5) | `0x033A22` post_lean_step_77D8 |
| `0x0CBFB0` | f32 | -0.06 | same | [77D8] = limit(**it**, -0.5 to 0.5)<br>returns limit(**it**, -0.5 to 0.5) | `0x033A22` post_lean_step_77D8 |
| `0x0CBFB4` | f32 | 70 | same | **it** > [7830] | `0x033AD4` post_lean_counter_7824 |
| `0x0CBFB8` | f32 | 0.05 | same | [77E8] = **it** | `0x033278` cl_target_start |
| `0x0CBFBC` | f32 | 0.05 | same | [77E8] = **it** | `0x033D1C` cl_target_vapour_term_77E4 |
| `0x0CBFC0` | f32 | 0.025 | same | [77EC] = **it** | `0x033278` cl_target_start |
| `0x0CBFC4` | f32 | 0.125 | same | [77E4] = min(smooth([77E0], [77E4], **it**), [77F0])<br>returns min(smooth([77E0], [77E4], **it**), [77F0]) | `0x033D1C` cl_target_vapour_term_77E4 |
| `0x0CBFC8` | f32 | 0.015 | same | [77F0] = **it**<br>[77F0] = **it** or 0.015 | `0x033278` cl_target_start<br>`0x033D1C` cl_target_vapour_term_77E4 |
| `0x0CBFCC` | f32 | 0.015 | same | [77F0] = 0.015 or **it** | `0x033D1C` cl_target_vapour_term_77E4 |
| `0x0CBFD0` | f32 | 10000 | same | **it** > [6624] | `0x033DBE` write_77F4_always_0 |
| `0x0CBFD4` | f32 | 10000 | same | **it** > [6624] | `0x033DBE` write_77F4_always_0 |
| `0x0CBFD8` | f32 | 10000 | same | **it** > [6624] | `0x033DBE` write_77F4_always_0 |
| `0x0CBFDC` | f32 | 10000 | same | **it** > [6624] | `0x033DBE` write_77F4_always_0 |
| `0x0CBFE0` | f32 | 0 | same | **it** > [62F8] | `0x033DBE` write_77F4_always_0 |
| `0x0CBFE4` | f32 | 0 | same | **it** > [62F8] | `0x033DBE` write_77F4_always_0 |
| `0x0CBFE8` | f32 | 0 | same | **it** > [65FC] | `0x033DBE` write_77F4_always_0 |
| `0x0CBFEC` | f32 | 0 | same | **it** > [65FC] | `0x033F9E` cl_target_test_part_77F8 |
| `0x0CBFF0` | f32 | 0 | same | [77F8] = **it** or 0 | `0x033F9E` cl_target_test_part_77F8 |
| `0x0CBFF4` | f32 | 4 | same | **it** > [65FC] | `0x0340A0` special_exit_blend_term |
| `0x0CBFF8` | f32 | 10 | same | [780C] = min(([780C] + **it**), 1) | `0x0340A0` special_exit_blend_term |
| `0x0CBFFC` | f32 | 10 | same | [780C] = max(([780C] - **it**), 0) | `0x0340A0` special_exit_blend_term |
| `0x0CC000` | f32 | 2 | same | **it** > \|([6540] - [77C8]) - 0\| | `0x0342A8` cl_handover_error_7814_7818 |
| `0x0CC004` | f32 | 20 | same | **it** > [7818] | `0x0342A8` cl_handover_error_7814_7818 |
| `0x0CC008` | f32 | 0 | same | **it** > [7818] | `0x0342A8` cl_handover_error_7814_7818 |
| `0x0CC00C` | f32 | 1 | same | [7818] = max(([7818] - **it**), 0)<br>[7818] = min(([7818] + **it**), 0)<br>returns \|([6540] - [77C8]) - 0\| or max(([7818] - **it**), 0) | `0x0342A8` cl_handover_error_7814_7818 |
| `0x0CC010` | f32 | 0 | same | [781C] = **it** or 0 | `0x03439E` cl_target_addend_781C_const |
| `0x0CC014` | f32 | 200 | same | **it** > [64D8] | `0x0343CE` write_7820_from_ol_delay |
| `0x0CC018` | f32 | 190 | same | **it** > [64D8] | `0x0343CE` write_7820_from_ol_delay |
| `0x0CC01C` | f32 | 0 | same | [7820] = **it** or 0 | `0x0343CE` write_7820_from_ol_delay |
| `0x0CC020` | f32 | 70 | same | **it** > [788C] | `0x0345A4` afl_enable_conjunctions_78A3_7883 |
| `0x0CC024` | f32 | 75 | same | **it** > [7888] | `0x034778` afl_gate_7884 |
| `0x0CC028` | f32 | 95 | same | **it** > [7888] | `0x034778` afl_gate_7884 |
| `0x0CC02C` | f32 | 0.012 | same | **it** > \|[7890] - 0\| | `0x034778` afl_gate_7884 |
| `0x0CC030` | f32 | -2 | same | ? > **it** | `0x034778` afl_gate_7884 |
| `0x0CC034` | f32 | -1 | same | ? > **it** | `0x034778` afl_gate_7884 |
| `0x0CC040` | f32 | 10000 | same | [7AB4] > **it** | `0x034778` afl_gate_7884 |
| `0x0CC044` | f32 | 0.02 | same | **it** > \|[7878] - ?\| | `0x034884` afl_learning_step |
| `0x0CC048` | f32 | 0.05 | same | **it** > ? | `0x034884` afl_learning_step |
| `0x0CC04C` | f32 | -0.25 | same | a cell = limit((? - 0.001), **it** to 0.25) | `0x034884` afl_learning_step |
| `0x0CC050` | f32 | 0.25 | same | a cell = limit((? - 0.001), -0.25 to **it**) | `0x034884` afl_learning_step |
| `0x0CC054` | f32 | 0.99 | same | **it** > ? | `0x034884` afl_learning_step |
| `0x0CC058` | f32 | 1.01 | same | **it** > ? | `0x034884` afl_learning_step |
| `0x0CC05C` | f32 | 0.001 | same | a cell = limit((? - **it**), -0.25 to 0.25) | `0x034884` afl_learning_step |
| `0x0CC060` | f32 | 0.02 | same | **it** > \|[7878] - ?\| | `0x034B1C` afl_applied_value_update |
| `0x0CC06C` | f32 | 0.0156 | same | [7878] = limit(limit(smooth(?, [7878], **it**), -0.25 to 0.25), -0.5 to 0.5)<br>returns limit(limit(smooth(?, [7878], **it**), -0.25 to 0.25), -0.5 to 0.5) | `0x034B1C` afl_applied_value_update |
| `0x0CC070` | f32 | 1.6 | same | **it** > [63C4] | `0x034D52` afl_cell_index_34D52 |
| `0x0CC080` | f32 | 80 | same | **it** > [63C4] | `0x034D52` afl_cell_index_34D52 |
| `0x0CC084` | f32 | 0.95 | same | [7708] > **it** | `0x034C54` afc_lag_window_counter |
| `0x0CC088` | f32 | 1.05 | same | **it** > [7708] | `0x034C54` afc_lag_window_counter |
| `0x0CC08C` | f32 | 35 | same | **it** > [6354] | `0x034CC8` afl_start_delay_over_7880 |
| `0x0CC090` | f32 | 0 | same | **it** > [7874] | `0x034CEE` afl_wait_after_change_787C |
| `0x0CC094` | f32 | 6000 | same | **it** > [7914] | `0x034F94` enable_gate_7912 |
| `0x0CC098` | f32 | 0.895 | same | **it** > ? | `0x034F94` enable_gate_7912 |
| `0x0CC09C` | f32 | 1.036 | same | **it** > ? | `0x034F94` enable_gate_7912 |
| `0x0CC0A0` | f32 | 0.15 | same | **it** > [7918] | `0x034F94` enable_gate_7912 |
| `0x0CC0A4` | f32 | -40 | same | **it** > [791C] | `0x034F94` enable_gate_7912 |
| `0x0CC0A8` | f32 | -0.01 | same | **it** > [318C] | `0x034F28` ctl7904_init_tail |
| `0x0CC0AC` | f32 | 0.01 | same | **it** > [318C] | `0x034F28` ctl7904_init_tail |
| `0x0CC0B0` | f32 | -0.001 | same | [7908] = ([7904] / **it**)<br>[7908] = ([318C] / **it**) or (? / **it**)<br>[78C8] = **it** | `0x034F28` ctl7904_init_tail<br>`0x034F94` enable_gate_7912<br>`0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC0B4` | f32 | -0.01 | same | [7904] = ((**it** / 1) + [318C])<br>[7944] = ((**it** / 1) + ((0.004 / -1) + -0.024)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0CC0B8` | f32 | 0.01 | same | [7944] = ((**it** / 1) + ((-0.01 / -1) + 0.028))<br>returns ((**it** / 1) + ((-0.01 / -1) + 0.028))<br>(-0.01 or 0 or **it** / 1) | `0x035E88` ctl7904_filter_start<br>`0x034F28` ctl7904_init_tail |
| `0x0CC0BC` | f32 | 1 | same | [7904] = ((-0.01 / **it**) + [318C])<br>[7944] = ((0.01 / **it**) + ((-0.01 / -1) + 0.028))<br>[7944] = ((-0.01 / **it**) + ((0.004 / -1) + -0.024)) | `0x034F28` ctl7904_init_tail<br>`0x035E88` ctl7904_filter_start |
| `0x0CC0C0` | f32 | -1 | same | [318C] = ((-0.01 / **it**) + 0.028)<br>[7944] = ((0.01 / 1) + ((-0.01 / **it**) + 0.028))<br>[318C] = ((0.004 / **it**) + -0.024) | `0x035E88` ctl7904_filter_start |
| `0x0CC0C4` | f32 | 0.25 | same | [78B4] = smooth([43FC], [78B4], **it**)<br>returns smooth([43FC], [78B4], **it**) | `0x0351FA` ctl7904_rear_volt_lag |
| `0x0CC0C8` | f32 | 0 | same | limit(smooth((0.7 + [78AC]), [78B8], 0.1), **it** to 1) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0CC` | f32 | 1 | same | limit(smooth((0.7 + [78AC]), [78B8], 0.1), 0 to **it**) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0D0` | f32 | 0.7 | same | [78B8] = **it**<br>(**it** + [78AC])<br>smooth((**it** + [78AC]), [78B8], 0.1) | `0x034EC8` ctl7904_init<br>`0x035218` ctl7904_rear_target_lag |
| `0x0CC0D4` | f32 | 0.1 | same | [78B8] = smooth([7924], [78B8], **it**)<br>returns smooth([7924], [78B8], **it**) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0D8` | f32 | 0.1 | same | smooth((0.7 + [78AC]), [78B8], **it**)<br>limit(smooth((0.7 + [78AC]), [78B8], **it**), 0 to 1) | `0x035218` ctl7904_rear_target_lag |
| `0x0CC0DC` | f32 | 0 | same | [78AC] = **it** | `0x03528A` ctl7904_offset_by_speed |
| `0x0CC0E0` | f32 | 10 | same | [65FC] > **it** | `0x03528A` ctl7904_offset_by_speed |
| `0x0CC0E4` | f32 | 30 | same | [65FC] > **it** | `0x03528A` ctl7904_offset_by_speed |
| `0x0CC0E8` | f32 | 0.0048 | same | ([78B8] - **it**) > [78B4] | `0x0352DE` |
| `0x0CC0EC` | f32 | 0.995 | same | [78BC] = **it** | `0x035340` |
| `0x0CC0F0` | f32 | 0.98 | same | [78BC] = **it** | `0x035340` |
| `0x0CC0F4` | f32 | 0.98 | same | [78BC] = **it** | `0x035340` |
| `0x0CC0F8` | f32 | 0.98 | same | [78BC] = **it** | `0x035340` |
| `0x0CC0FC` | f32 | -1.25 | same | [78C4] = ((**it** * table 0AC558) * table 0AC56C) | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC100` | f32 | 0 | same | [78C4] = ((**it** * table 0AC580) * table 0AC594) | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC104` | f32 | -0.001 | same | [78C8] = **it** | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC108` | f32 | 0.07 | same | [78D8] = **it** or 0 | `0x0353BC` ctl7904_gain_and_window_select |
| `0x0CC10C` | f32 | 0.25 | same | [78EC] = smooth([78E4], [78E8], **it**) | `0x0355B8` windowed_pi_controller_out_7904 |
| `0x0CC110` | f32 | 25 | same | **it** > [7958] | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC114` | f32 | 8 | same | **it** > [7958] | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC118` | f32 | 70 | same | **it** > [7954] | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC11C` | f32 | 0.06 | same | **it** > ? | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC120` | f32 | 0.02 | same | **it** > [7960] | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC124` | f32 | 1000 | same | **it** > [7964] | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC128` | f32 | 3000 | same | **it** > [7964] | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC12C` | f32 | 300 | same | **it** > [7968] | `0x0358A0` ctl7904_learn_allowed_7950 |
| `0x0CC130` | f32 | 8 | same | **it** > [7958] | `0x0359A4` filter_vote_step_318C |
| `0x0CC134` | f32 | 0 | same | **it** > ([7944] - [318C]) | `0x0359A4` filter_vote_step_318C |
| `0x0CC138` | f32 | 0 | same | **it** > ([7944] - [318C]) | `0x0359A4` filter_vote_step_318C |
| `0x0CC13C` | f32 | -0.06 | same | max(([318C] - 0.0005), **it**) | `0x0359A4` filter_vote_step_318C |
| `0x0CC140` | f32 | 0.06 | same | argument f4 of 0x035F48: [318C] or min(([318C] + 0.0005), **it**)<br>min(([318C] + 0.0005), **it**) | `0x0359A4` filter_vote_step_318C |
| `0x0CC144` | f32 | 0.0005 | same | argument f4 of 0x035F48: [318C] or min(([318C] + **it**), 0.06)<br>([318C] + **it**)<br>min(([318C] + **it**), 0.06) | `0x0359A4` filter_vote_step_318C |
| `0x0CC148` | f32 | 0 | same | ([797C] + **it**) > [7944] | `0x0359A4` filter_vote_step_318C |
| `0x0CC14C` | f32 | 0 | same | ([7980] + **it**) > [7944] | `0x0359A4` filter_vote_step_318C |
| `0x0CC150` | f32 | 0.0005 | same | ([318C] + **it**)<br>min(([318C] + **it**), 0.05)<br>([318C] - **it**) | `0x0359A4` filter_vote_step_318C |
| `0x0CC154` | f32 | -0.05 | same | max(([318C] - 0.0005), **it**)<br>limit(([318C] + 0.0005), **it** to 0) | `0x0359A4` filter_vote_step_318C |
| `0x0CC158` | f32 | 0.05 | same | min(([318C] + 0.0005), **it**)<br>limit(([318C] - 0.0005), 0 to **it**) | `0x0359A4` filter_vote_step_318C |
| `0x0CC15C` | f32 | 0.0005 | same | ([318C] + **it**)<br>limit(([318C] + **it**), -0.05 to 0) | `0x0359A4` filter_vote_step_318C |
| `0x0CC160` | f32 | 0.0005 | same | ([318C] - **it**)<br>limit(([318C] - **it**), 0 to 0.05) | `0x0359A4` filter_vote_step_318C |
| `0x0CC164` | f32 | 10 | same | **it** > [7944] | `0x035DE4` rear_trim_learn_count_7948 |
| `0x0CC168` | f32 | -1 | same | [7944] > **it** | `0x035E2C` ctl7904_far_off_count_7948 |
| `0x0CC5F0` | f32 | 11 | same | **it** > [4130] | `0x02F768` start_history_clear |

## Cells in the list

| Cell | Project name |
|---|---|
| `[3164]` | fuel_pump_command_count |
| `[3168]` | kept_test_mode_key_presses_3168 |
| `[318C]` | ctl7904_centre_rec |
| `[4130]` | battery_voltage |
| `[43FC]` | rear_o2_volts_raw |
| `[620C]` | manifold_pressure |
| `[62F8]` | plate_opening_above_idle_plate |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_at_start |
| `[6364]` | intake_air_temp |
| `[63C4]` | mass_airflow_gps |
| `[64D8]` | accel_pedal |
| `[6540]` | front_o2_lambda_lag |
| `[6574]` | air_pump_rise_mmhg |
| `[65F0]` | crank_step_two_turns |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[67EC]` | passes_since_cranking |
| `[6898]` | atm_pressure_current |
| `[68D0]` | air_pump_rise_expected_running |
| `[7244]` | eeprom_writeback_state |
| `[72A8]` | crank_end_rpm |
| `[72C4]` | start_history_passes_a |
| `[72C6]` | cranking_passes |
| `[72EC]` | cranking_rpm_factor |
| `[72F0]` | crank_factor_rpm_coolant |
| `[72F4]` | long_crank_fuel_factor |
| `[7300]` | crank_test_addend |
| `[7304]` | test_pulse_cycle_count |
| `[730C]` | ffb_cylinder_2 |
| `[7310]` | ffb_cylinder_3 |
| `[7314]` | ffb_cylinder_4 |
| `[733C]` | pulse_lower_clamp |
| `[7340]` | ffb_scale |
| `[7354]` | post_start_addend_a |
| `[7368]` | post_start_a_start_kind |
| `[7374]` | post_start_addend_b |
| `[7388]` | post_start_b_value_1 |
| `[738C]` | post_start_b_value_2 |
| `[73A4]` | min_warmup_enrichment_total |
| `[73B0]` | wall_model_load_input |
| `[73B4]` | transient_fuel_total |
| `[73D0]` | ffb_follower_fast |
| `[73D4]` | wall_load_slow |
| `[73D8]` | load_change_fast |
| `[73DC]` | load_change_slow |
| `[73E0]` | transient_multiplier_part_1 |
| `[73E4]` | transient_mult_part_b |
| `[73E8]` | transient_airpressure_factor |
| `[73EC]` | load_change_two_passes |
| `[73F4]` | transient_t2 |
| `[73F8]` | transient_t3 |
| `[73FC]` | transient_mult_decay |
| `[7404]` | transient_hold_limit |
| `[7408]` | load_history_1 |
| `[740C]` | load_history_2 |
| `[7410]` | load_history_3 |
| `[742C]` | transient_t2_rise |
| `[7430]` | transient_t2_fall |
| `[745B]` | cl_passes_since_test_a |
| `[745C]` | cl_passes_since_test_b |
| `[7464]` | post_cut_hold_firings |
| `[7468]` | cut_tier_passes |
| `[746C]` |  |
| `[7474]` | afc_model_T |
| `[7488]` |  |
| `[74A8]` |  |
| `[74B0]` |  |
| `[76D4]` | afc_correction |
| `[76D8]` | afc_model_out_a |
| `[7704]` | afc_lag_1_64_a |
| `[7708]` | afc_lag_1_128 |
| `[770C]` | afc_lag_1_64_b |
| `[7710]` | afc_hi_bound |
| `[7714]` | afc_lo_bound |
| `[7718]` | afc_lo_bound_start |
| `[771C]` | afc_7348_history_ratio |
| `[7724]` | afc_hi_track_target |
| `[7728]` | afc_lo_track_target |
| `[7730]` | afc_bound_cap |
| `[77AC]` | afc_bound_width |
| `[77B0]` | afc_hi_bound_timer |
| `[77B2]` | afc_lo_bound_timer |
| `[77B6]` | afc_bound_mode_counter |
| `[77BC]` | cl_lambda_target |
| `[77C0]` | cl_target_special_value |
| `[77C4]` | cl_lambda_target_limited |
| `[77C8]` | cl_lambda_target_out |
| `[77CC]` | cl_target_entry_error |
| `[77D8]` | post_lean_target_step_now |
| `[77DC]` | cl_target_part_033CC0 |
| `[77E0]` |  |
| `[77E4]` | cl_target_vapour_term |
| `[77E8]` | cl_target_constant_a |
| `[77EC]` | cl_target_constant_b |
| `[77F0]` | cl_target_constant_c |
| `[77F8]` | cl_target_term_77F8_zero |
| `[7800]` | cl_target_warmup_limit |
| `[780C]` | special_blend_factor |
| `[7810]` | special_exit_blend |
| `[7818]` | cl_handover_error_left |
| `[781C]` | cl_target_addend_zero |
| `[7820]` | ol_delay_window_term |
| `[7824]` | post_lean_passes_left |
| `[7830]` | coolant_copy_cl_target |
| `[7834]` | rear_o2_volts_at_pass |
| `[7856]` | post_lean_wait_zero |
| `[7858]` | passes_since_throttle_change |
| `[785A]` | passes_since_neutral_changed_785A |
| `[785C]` | cl_target_dead_count_a |
| `[785E]` | cl_target_dead_count_b |
| `[7860]` | write_77F4_passes |
| `[7874]` | pulse_rule_7D68_copy |
| `[7878]` | afl_applied_factor |
| `[787C]` | afl_vote_window |
| `[7880]` | afl_start_wait_over_7880 |
| `[7881]` | afl_window_samples |
| `[7882]` | afl_window_votes |
| `[7888]` | afl_gate_coolant |
| `[788C]` | afl_gate_air_temp |
| `[7890]` | afl_gate_load_change |
| `[7898]` | afl_gate_vapour_state |
| `[789C]` | afl_vote_passes |
| `[789E]` | afl_window_passes |
| `[78A7]` |  |
| `[78A8]` |  |
| `[78A9]` | afl_steady_passes |
| `[78AC]` | rear_target_offset_by_speed |
| `[78B4]` | rear_o2_volts_lag_for_side |
| `[78B8]` | rear_o2_target_smoothed |
| `[78BC]` |  |
| `[78C4]` |  |
| `[78C8]` |  |
| `[78D8]` |  |
| `[78E4]` |  |
| `[78E8]` |  |
| `[78EC]` |  |
| `[7904]` | rear_trim_to_cl_target |
| `[7908]` |  |
| `[7914]` | rear_trim_gate_rpm |
| `[7918]` | rear_trim_gate_load |
| `[791C]` | rear_trim_gate_coolant |
| `[7924]` | rear_o2_target_raw |
| `[7944]` | rear_trim_kept_copy |
| `[7948]` | rear_trim_far_off_passes |
| `[794A]` |  |
| `[794C]` | rear_trim_start_word |
| `[794E]` |  |
| `[794F]` |  |
| `[7954]` | ctl7904_block_base |
| `[7958]` | rear_learn_airflow |
| `[7960]` | rear_learn_load_change |
| `[7964]` | rear_learn_rpm |
| `[7968]` | ctl7904_copy_speed |
| `[797C]` | rear_learn_band_low |
| `[7980]` | rear_learn_band_high |
| `[7984]` | rear_learn_vapour_state |
| `[7986]` | ctl7904_pass_divider |
| `[7988]` | ctl7904_allowed_count |
| `[798C]` | ol_enrichment |
| `[7A20]` | hot_coolant_enrichment |
| `[7A78]` | per_cyl_addend_0 |
| `[7A7C]` | per_cyl_addend_1 |
| `[7AB4]` | injector_pair_factor_one |
| `[7B44]` | idle_balance_fuel_0 |
| `[7B48]` | idle_balance_fuel_1 |
| `[7BA8]` | rich_target_part |
| `[7BCC]` | post_cut_fuel_term |
| `[7BDC]` | cl_target_max |
| `[7BE4]` | air_pump_fuel |
| `[7C9A]` | overrun_cut_tier |
| `[895C]` | idle_speed_target_final |
| `[9164]` | cam_position_ch0_f32 |
| `[9168]` | cam_position_ch1_f32 |
