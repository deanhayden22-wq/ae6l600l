# Numbers no definition names: Self-tests

1254 single numbers read by the code at `0x066000`..`0x0A8FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
(no notes yet)
<!-- notes -->

| Address | Name | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|---|
| `0x0C21BA` | brake_contact_check_allowed_limit | u8 | 1 | same | **it** = 1<br>returns **it** or 0x0584C8() | `0x06CE5E` brake_contact_check_allowed |
| `0x0C21BB` | brake_contact_counters_brake_right_times_limit | u8 | 8 | same | [95C4] >= **it** | `0x06CE8A` brake_contact_counters |
| `0x0C21BC` | brake_contact_counters_brake_on_alone_times_limit_1 | u8 | 8 | same | [95C0] >= **it** | `0x06CE8A` brake_contact_counters |
| `0x0C21BD` | brake_contact_counters_brake_off_alone_times_limit_1 | u8 | 8 | same | [95C1] >= **it** | `0x06CE8A` brake_contact_counters |
| `0x0C21BE` | brake_contact_counters_brake_on_alone_times_limit_2 | u8 | 8 | same | [95C2] >= **it** | `0x06CE8A` brake_contact_counters |
| `0x0C21BF` | brake_contact_counters_brake_off_alone_times_limit_2 | u8 | 8 | same | [95C3] >= **it** | `0x06CE8A` brake_contact_counters |
| `0x0C222C` | cruise_button_stuck_stalk_buttons_free_passes_limit | u16 | 250 | same | [9640] >= **it** | `0x06E2C6` cruise_button_stuck_check |
| `0x0C222E` | cruise_button_stuck_cruise_button_held_passes_limit | u16 | 16250 | same | [9636] >= **it**<br>[9638] >= **it**<br>[963A] >= **it** | `0x06E2C6` cruise_button_stuck_check |
| `0x0C23F8` | brake_contact_counters_speed_limit_high | f32 | 40 | same | **it** > [65FC] | `0x06CE8A` brake_contact_counters |
| `0x0C23FC` | brake_contact_counters_speed_limit_low | f32 | 1 | same | **it** > [65FC] | `0x06CE8A` brake_contact_counters |
| `0x0C304C` | fuel_level_average_run_passes_limit | u16 | 625 | same | [67EC] >= **it** | `0x0714A4` fuel_level_min_max |
| `0x0C308A` | throttle_fine_top_throttle_counts_main_margin | u16 | 98 | same | [6242] >= ([ABAC] - **it**) | `0x08F864` throttle_reading_pair_check |
| `0x0C472D` | starter_relay_low_test_starter_relay_crank_passes_limit | u8 | 13 | same | [A844] >= **it** | `0x08CE14` starter_relay_low_test |
| `0x0C472E` | starter_signal_low_test_p0616_crank_passes_limit | u8 | 13 | same | [A850] >= **it** | `0x08D09E` starter_signal_low_test |
| `0x0C472F` | pedal_compare_counters_pedal_rest_relearn_count_limit | u8 | 10 | same | [21FC] >= **it** | `0x06C4A2` pedal_compare_counters |
| `0x0C4731` | rom_sum_at_key_on_limit | u8 | 2 | same | ? > **it**<br>? >= **it** | `0x087C9E` rom_sum_at_key_on |
| `0x0C4732` | cpu_self_test_judge_limit | u8 | 2 | same | ? >= **it** | `0x07EF4A` cpu_self_test_judge |
| `0x0C4733` | torque_self_test_26_limit | u8 | 90 | same | **it** = 90 | `0x07E31C` torque_self_test_26 |
| `0x0C4738` | self_test_gearbox_ignored_test_sum_value | u8 | 2 | same | [A2F0] = **it**<br>[A338] = ([A338] + **it**) | `0x07EC02` self_test_gearbox_ignored |
| `0x0C473B` | self_test_cruise_torque_test_fixed_sum_step_up | u8 | 0 | same | [A338] = ([A338] + **it**) | `0x07EC6E` self_test_cruise_permit |
| `0x0C473C` | call_count_answer_pair4_answer_value | u8 | 8 | same | [9794] = (**it** + -1)<br>[9794] = **it** | `0x0717EC` call_count_answer |
| `0x0C4744` | p0111_allowed_p0111_stops_limit_high | u8 | 3 | same | [A863] >= **it** or 1 | `0x08D5EE` p0111_allowed |
| `0x0C4745` | p0111_allowed_p0111_stops_limit_low | u8 | 1 | same | [A863] >= 3 or **it** | `0x08D5EE` p0111_allowed |
| `0x0C4746` | p0111_stop_count_p0111_stop_seconds_wanted_value | u8 | 1 | same | [A874] = table 0AB2A4 or **it** | `0x08D3D6` p0111_stop_count |
| `0x0C4747` | p0111_drive_gate_p0111_speed_passes_limit | u8 | 15 | same | [A873] >= **it** | `0x08D498` p0111_drive_gate |
| `0x0C4748` | p0111_drive_gate_p0111_airflow_passes_limit | u8 | 15 | same | [A864] >= **it** | `0x08D498` p0111_drive_gate |
| `0x0C4749` | p0116_keyon_average_p0116_readings_limit | u8 | 10 | same | [30D8] >= **it** | `0x08FDEE` p0116_keyon_average |
| `0x0C474A` | dtc_inhibit_list_test_limit | u8 | 0 | same | **it** = 0 | `0x0A6728` dtc_inhibit_list_test |
| `0x0C474B` | cat_monitor_limit | u8 | 0 | same | **it** = 0 | `0x073A74` cat_monitor_permit |
| `0x0C474C` | catalyst_test_measuring_flag_limit_1 | u8 | 31 | same | [98E4] >= **it** | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C474D` | catalyst_test_measuring_flag_catalyst_start_mark_limit | u8 | 4 | same | [98E6] >= **it** | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C474E` | catalyst_front_swing_sum_limit | u8 | 3 | same | [98E2] >= **it**<br>[98E3] >= **it** | `0x074054` catalyst_front_swing_sum<br>`0x07411E` catalyst_rear_swing_sum |
| `0x0C474F` | catalyst_measuring_catalyst_lambda_on_target_limit | u8 | 31 | same | [98E5] >= **it** | `0x0745FE` catalyst_measuring_step |
| `0x0C4750` | misfire_200_limits_load_misfire_limit_in_turns_value | u8 | 17 | same | [9FCF] = **it** | `0x079F70` misfire_200_limits_load |
| `0x0C4751` | misfire_200_limits_load_misfire_limit_2_value | u8 | 3 | same | [9FD0] = **it**<br>returns **it** | `0x079F70` misfire_200_limits_load |
| `0x0C4752` | misfire_signal_limit | u8 | 12 | same | **it** = 0<br>[A01B] >= ((**it** + -1) + 65) or ((**it** + -1) or 0 + 65)<br>[A01B] >= ((**it** + -1) + 52) or ((**it** + -1) or 0 + 52) | `0x0764EE` misfire_signal_writer |
| `0x0C4753` | misfire_start_values_argument_1 | u8 | 2 | same | argument r4 of 0x00BA84: **it** | `0x074A82` misfire_start_values |
| `0x0C4754` | misfire_start_values_argument_2 | u8 | 2 | same | argument r4 of 0x00BA84: **it** | `0x074A82` misfire_start_values |
| `0x0C4755` | misfire_start_values_argument_3 | u8 | 27 | same | argument r5 of 0x00BA84: **it** | `0x074A82` misfire_start_values |
| `0x0C4756` | misfire_start_values_argument_4 | u8 | 27 | same | argument r5 of 0x00BA84: **it** | `0x074A82` misfire_start_values |
| `0x0C4758` | misfire_load_steady_limit_1 | u8 | 1 | same | ? > **it** or 1 | `0x07737E` misfire_load_steady |
| `0x0C4759` | misfire_load_steady_limit_2 | u8 | 1 | same | ? > 1 or **it** | `0x07737E` misfire_load_steady |
| `0x0C475A` | misfire_rpm_misfire_rpm_compare_divider_limit | u8 | 1 | same | [A1F0] >= **it** | `0x077538` misfire_rpm_step |
| `0x0C475B` | misfire_throttle_steady_timer_misfire_passes_since_limit | u8 | 1 | same | [9FC8] > **it** | `0x0775C2` misfire_throttle_steady_timer |
| `0x0C475C` | misfire_start_values_misfire_delay_firings_value | u8 | 4 | same | [9FC7] = **it**<br>[9FC7] = **it** or 255 | `0x074A82` misfire_start_values<br>`0x077868` misfire_delay_reload |
| `0x0C475D` | misfire_delay_reload_misfire_delay_firings_value | u8 | 255 | same | [9FC7] = 4 or **it** | `0x077868` misfire_delay_reload |
| `0x0C475E` | misfire_rough_pass_count_gearbox_torque_request_limit | u8 | 2 | same | [5E94] >= **it**<br>[5E94] > **it** | `0x0782B4` misfire_rough_pass_count<br>`0x078AC2` misfire_confirm_B |
| `0x0C475F` | misfire_rough_pass_count_misfire_firings_since_last_limit_high | u8 | 35 | same | [A200] >= **it** or 25 | `0x0782B4` misfire_rough_pass_count |
| `0x0C4760` | misfire_rough_pass_count_misfire_firings_since_last_limit_low | u8 | 25 | same | [A200] >= 35 or **it** | `0x0782B4` misfire_rough_pass_count |
| `0x0C4761` | misfire_confirm_B_misfire_same_pattern_repeats_limit | u8 | 10 | same | [9FCC] >= **it** | `0x078AC2` misfire_confirm_B |
| `0x0C4762` | misfire_start_values_misfire_windows_to_discard_value | u8 | 1 | same | [9FCD] = **it** | `0x074A82` misfire_start_values |
| `0x0C4765` | misfire200_window_good_misfire_rough_passes_200_limit | u8 | 4 | same | ? >= [9FC9]<br>? >= [9FCA] | `0x079A30` misfire200_window_good<br>`0x079F8E` misfire1000_window_end |
| `0x0C4768` | misfire_lean_flag_misfire_too_lean_passes_limit | u8 | 1 | same | [A1F5] >= **it** | `0x07A724` misfire_lean_flag |
| `0x0C4769` | misfire_learn_spoiled_misfire_rough_passes_200_limit | u8 | 1 | same | [9FC9] >= **it**<br>[9FA8] >= **it** | `0x07A7E8` misfire_learn_spoiled |
| `0x0C476A` | misfire_learn_allowed_misfire_wait_starter_limit | u8 | 8 | same | [A1F6] >= **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C476B` | misfire_learn_allowed_misfire_wait_cut_limit | u8 | 16 | same | [A1F7] >= **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C476C` | misfire_learn_allowed_misfire_wait_purge_limit | u8 | 8 | same | [A1F8] >= **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C476D` | misfire_learn_allowed_limit | u8 | 0 | same | **it** = 0 | `0x07AB36` misfire_learn_allowed |
| `0x0C476E` | misfire_start_values_misfire_learn_wait_value | u8 | 8 | same | [A01D] = **it** | `0x074A82` misfire_start_values |
| `0x0C476F` | misfire_learn_store_limit_high | u8 | 30 | same | ? >= **it** | `0x07B05A` misfire_learn_store |
| `0x0C4770` | misfire_learn_share_rows_number | u8 | 7 | same | **it** has a bit of the other | `0x07B2D2` misfire_learn_share_rows |
| `0x0C4771` | misfire_kept_values_reset_misfire_test_coil_every_value | u8 | 255 | same | [2BFA] = **it** | `0x074C7E` misfire_kept_values_reset |
| `0x0C4772` | misfire_start_values_misfire_test_coil_cylinders_value | u8 | 0 | same | [A157] = **it** | `0x074A82` misfire_start_values |
| `0x0C4773` | misfire_start_values_misfire_test_injector_single_value | u8 | 0 | same | [A158] = **it** | `0x074A82` misfire_start_values |
| `0x0C4774` | misfire_start_values_misfire_test_injector_pairs_value_1 | u8 | 0 | same | [A159] = **it** | `0x074A82` misfire_start_values |
| `0x0C4775` | misfire_start_values_misfire_test_injector_pairs_value_2 | u8 | 0 | same | [A15A] = **it** | `0x074A82` misfire_start_values |
| `0x0C4776` | misfire_counting_allowed_limit | u8 | 0 | same | **it** = 0<br>**it** = 1<br>**it** = 2 | `0x0778E4` misfire_counting_allowed |
| `0x0C4777` | rear_trim_code_allowed_rear_trim_codes_ready_passes_limit | u8 | 4 | same | [A82C] >= **it** | `0x08C442` rear_trim_code_allowed |
| `0x0C4778` | p2097_count_p2097_passes_limit | u8 | 4 | same | [A82D] >= **it** | `0x08C578` p2097_count |
| `0x0C4779` | p2097_count_p2097_passes_failed_before_limit | u8 | 4 | same | [A833] >= **it** | `0x08C578` p2097_count |
| `0x0C477A` | p2097_set_code_values_flag_limit | u8 | 1 | same | [A820] >= **it** | `0x08C634` p2097_set |
| `0x0C477B` | p2097_clear_p2097_good_passes_limit | u8 | 4 | same | [A82F] >= **it**<br>[A831] >= **it** | `0x08C64E` p2097_clear |
| `0x0C477C` | p2097_clear_p2097_good_passes_failed_limit | u8 | 4 | same | [A835] >= **it**<br>[A837] >= **it** | `0x08C64E` p2097_clear |
| `0x0C477D` | p2096_count_p2096_passes_limit | u8 | 4 | same | [A82E] >= **it** | `0x08C84C` p2096_count |
| `0x0C477E` | p2096_count_p2096_passes_failed_before_limit | u8 | 4 | same | [A834] >= **it** | `0x08C84C` p2096_count |
| `0x0C477F` | p2096_set_p2096_times_reached_limit | u8 | 1 | same | [A821] >= **it** | `0x08C908` p2096_set |
| `0x0C4780` | p2096_clear_p2096_good_passes_limit | u8 | 4 | same | [A830] >= **it**<br>[A832] >= **it** | `0x08C922` p2096_clear |
| `0x0C4781` | p2096_clear_p2096_good_passes_failed_limit | u8 | 4 | same | [A836] >= **it**<br>[A838] >= **it** | `0x08C922` p2096_clear |
| `0x0C4782` | p0172_count_vapour_valve_on_passes_limit | u8 | 20 | same | [97C9] >= **it** | `0x071D14` p0172_count_permit |
| `0x0C4783` | lean_count_p0171_lean_passes_limit | u8 | 39 | same | [97DC] >= **it**<br>[97DE] >= **it** | `0x071F48` lean_count_p0171 |
| `0x0C4784` | lean_code_set_p0171_lean_code_events_limit_low | u8 | 5 | same | [97B8] >= **it** | `0x07200C` lean_code_set_p0171 |
| `0x0C4785` | lean_code_set_p0171_lean_code_events_limit_high | u8 | 255 | same | [97B8] >= **it** | `0x07200C` lean_code_set_p0171 |
| `0x0C4786` | lean_code_clear_p0171_lean_back_passes_limit | u8 | 39 | same | [97E0] >= **it**<br>[97E1] >= **it** | `0x072066` lean_code_clear_p0171 |
| `0x0C4787` | rich_code_count_rich_passes_limit | u8 | 39 | same | [97DD] >= **it**<br>[97DF] >= **it** | `0x072108` rich_code_count |
| `0x0C4788` | rich_code_set_rich_code_steps_limit_low | u8 | 5 | same | [97B9] >= **it** | `0x072218` rich_code_set |
| `0x0C4789` | rich_code_set_rich_code_steps_limit_high | u8 | 255 | same | [97B9] >= **it** | `0x072218` rich_code_set |
| `0x0C478A` | rich_code_clear_rich_back_passes_limit | u8 | 39 | same | [97E2] >= **it**<br>[97E3] >= **it** | `0x072272` rich_code_clear |
| `0x0C478B` | vapour_pause_on_trim_mixture_valve_pause_passes_limit | u8 | 39 | same | [97CA] >= **it** | `0x0724C8` vapour_pause_on_trim |
| `0x0C478C` | front_stuck_condition_count_front_stuck_passes_limit | u8 | 32 | same | [9320] >= **it** | `0x066880` front_stuck_condition_count |
| `0x0C478D` | front_stuck_low_count_limit | u8 | 78 | same | [9321] >= **it**<br>[9322] >= **it** | `0x066A0C` front_stuck_low_count<br>`0x066ABC` front_stuck_high_count |
| `0x0C478E` | o2mon_movement_every_64_movement_sample_divider_limit | u8 | 64 | same | [94E4] >= **it** | `0x0686A0` o2mon_movement_every_64 |
| `0x0C478F` | o2mon_sharpness_every_16_sharpness_sample_divider_limit | u8 | 16 | same | [94E5] >= **it** | `0x068722` o2mon_sharpness_every_16 |
| `0x0C4790` | front_o2_test_gate_limit_1 | u8 | 90 | same | **it** = 90 | `0x0693EC` front_o2_test_gate |
| `0x0C4791` | front_o2_test_conditions_limit | u8 | 0 | same | **it** = 0 | `0x069158` front_o2_test_conditions |
| `0x0C4792` | front_o2_test_gate_front_mean_passes_restart_limit | u8 | 0 | same | [94A2] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4793` | front_o2_test_gate_front_mean_passes_all_limit | u8 | 49 | same | [94A3] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4794` | front_o2_test_gate_front_swing_waves_limit | u8 | 255 | same | [94A5] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4795` | front_o2_test_load_change_load_change_divider_limit | u8 | 4 | same | [94E6] >= **it** | `0x069812` front_o2_test_load_change |
| `0x0C4796` | front_o2_test_square_wave_limit_low | u8 | 1 | same | **it** = 1 | `0x069A56` front_o2_test_square_wave |
| `0x0C4797` | o2test_middle_and_turn_mark_limit | u8 | 1 | same | [94A4] > **it**<br>[94A4] > (**it** + 1) | `0x069C80` o2test_middle_and_turn_mark<br>`0x06A2E0` front_o2_test_delay_average |
| `0x0C4798` | front_o2_test_done_front_delay_a_swings_limit | u8 | 3 | same | [94A6] >= **it**<br>[94A7] >= **it** | `0x06A568` front_o2_test_done |
| `0x0C4799` | front_o2_test_done_limit_low | u8 | 0 | same | **it** = 0 | `0x06A568` front_o2_test_done |
| `0x0C479A` | p0030_conditions_limit_1 | u8 | 82 | same | [9545] >= **it** or 82 | `0x06B4CE` p0030_conditions |
| `0x0C479B` | p0030_conditions_limit_2 | u8 | 82 | same | [9545] >= 82 or **it** | `0x06B4CE` p0030_conditions |
| `0x0C479C` | p0030_conditions_passes_without_fuel_cut_limit | u8 | 39 | same | [9544] >= **it** | `0x06B4CE` p0030_conditions |
| `0x0C479D` | p0030_judge_limit | u8 | 20 | same | [9546] >= **it**<br>[9547] >= **it** | `0x06B5CC` p0030_judge |
| `0x0C479E` | p0140_low_verdict_limit | u8 | 0 | same | **it** = 0 | `0x081120` p0140_highest_verdict |
| `0x0C479F` | p0140_low_ready_p0140_lean_cuts_a_limit | u8 | 1 | same | [A3F2] >= **it**<br>[A3F3] >= **it** | `0x0810F6` p0140_low_ready<br>`0x08143E` p0140_high_ready |
| `0x0C47A0` | rear_fall_verdict_limit | u8 | 0 | same | **it** = 0 | `0x0836CE` rear_fall_verdict |
| `0x0C47A1` | rear_fall_verdict_rear_fall_done_limit | u8 | 1 | same | [A494] >= **it** | `0x0836CE` rear_fall_verdict |
| `0x0C47A2` | rear_fall_verdict_rear_fall_passes_after_cut_limit | u8 | 1 | same | [A4B8] >= **it**<br>[A4B9] >= **it** | `0x0836CE` rear_fall_verdict |
| `0x0C47A3` | rear_rise_verdict_rear_rise_done_limit | u8 | 1 | same | [A4D4] >= **it** | `0x08406E` rear_rise_verdict |
| `0x0C47A4` | rear_rise_verdict_rear_rise_passes_after_cut_limit | u8 | 1 | same | [A4F8] >= **it** | `0x08406E` rear_rise_verdict |
| `0x0C47A5` | rear_stuck_rich_count_rear_cut_tier_limit | u8 | 4 | same | [A51B] >= **it** | `0x0846BE` rear_stuck_rich_count |
| `0x0C47A6` | idle_code_conditions_idle_code_ac_steady_passes_limit | u8 | 40 | same | [A35B] > **it**<br>[A350] > **it**<br>[A35C] > **it** | `0x07F106` idle_code_conditions |
| `0x0C47A7` | idle_code_low_ok_idle_code_low_good_count_limit | u8 | 78 | same | [A357] >= **it**<br>[A358] >= **it** | `0x07F32A` idle_code_low_ok<br>`0x07F36E` idle_code_high_ok |
| `0x0C47A8` | idle_code_low_count_idle_code_low_count_78_limit | u8 | 78 | same | [A359] >= **it**<br>[A35A] >= **it** | `0x07F3B2` idle_code_low_count<br>`0x07F460` idle_code_high_count |
| `0x0C47A9` | idle_code_low_report_idle_code_low_steps_limit | u8 | 3 | same | [A351] >= **it**<br>[A352] >= **it** | `0x07F418` idle_code_low_report<br>`0x07F4EA` idle_code_high_report |
| `0x0C47AA` | p0128_model_divider_limit | u8 | 2 | same | [AB5D] >= **it** | `0x08E4F4` p0128_step |
| `0x0C47AB` | p0128_sum_divider_limit | u8 | 2 | same | [AB5E] >= **it**<br>[A8C0] = ([A8C0] + ((**it** * 1 + 1) * 64)) | `0x08E4F4` p0128_step<br>`0x08E964` p0128_difference_sums |
| `0x0C47AC` | p0128_difference_sums_p0128_list_place_limit | u8 | 156 | same | [AB5C] >= **it** | `0x08E964` p0128_difference_sums |
| `0x0C47AD` | fuel_pump_relay_p0230_bad_passes_limit | u8 | 78 | same | [97A0] >= **it** | `0x0718C8` fuel_pump_relay_p0230 |
| `0x0C47AE` | crankcase_line_p04db_bad_passes_limit | u8 | 39 | same | [95AC] >= **it** | `0x06CC48` crankcase_line_p04db |
| `0x0C47AF` | neutral_code_auto_verdict_neutral_auto_off_passes_limit | u8 | 100 | same | [A394] >= **it**<br>[A395] >= **it** | `0x0801D6` neutral_code_auto_verdict |
| `0x0C47B1` | neutral_code_verdict_neutral_trips_stuck_on_limit_1 | u8 | 3 | same | [A396] >= **it** | `0x08034C` neutral_code_verdict |
| `0x0C47B2` | neutral_code_verdict_neutral_trips_stuck_off_limit_1 | u8 | 3 | same | [A397] >= **it** | `0x08034C` neutral_code_verdict |
| `0x0C47B3` | neutral_code_verdict_neutral_trips_stuck_on_limit_2 | u8 | 3 | same | [A398] >= **it** | `0x08034C` neutral_code_verdict |
| `0x0C47B4` | neutral_code_verdict_neutral_trips_stuck_off_limit_2 | u8 | 3 | same | [A399] >= **it** | `0x08034C` neutral_code_verdict |
| `0x0C47B5` | p2431_verdict_p2431_bad_passes_limit | u8 | 10 | same | [A589] >= **it** | `0x08614E` p2431_verdict |
| `0x0C47B6` | p2431_verdict_p2431_good_passes_limit | u8 | 8 | same | [A58A] >= **it** | `0x08614E` p2431_verdict |
| `0x0C47B7` | air_pump_test_allowed_air_pump_passes_since_on_limit | u8 | 0 | same | [A818] > **it** | `0x089286` air_pump_test_permission_by_codes |
| `0x0C47B8` | air_pulse_valve_1_judge_air_pulse_valve_1_windows_limit | u8 | 1 | same | [A72C] >= **it**<br>[A72D] >= **it** | `0x089AB6` air_pulse_valve_1_judge<br>`0x089D28` air_pulse_valve_2_judge |
| `0x0C47B9` | air_swing_valve_1_judge_air_swing_valve_1_passes_limit | u8 | 50 | same | [A72E] >= **it**<br>[A72F] >= **it** | `0x08A028` air_swing_valve_1_judge<br>`0x08A27C` air_swing_valve_2_judge |
| `0x0C47BA` | air_pulse_both_shut_judge_air_pulse_both_shut_windows_limit | u8 | 1 | same | [A730] >= **it** | `0x08A8AC` air_pulse_both_shut_judge |
| `0x0C47BB` | air_valve_p1410_result_p1410_bad_windows_limit | u8 | 20 | same | [960A] >= **it** | `0x06DD20` air_valve_p1410_result |
| `0x0C47BD` | wake_timer_first_setting_limit | u8 | 0 | same | **it** = 0 | `0x096B64` dtc_P2610_wake_timer_judge |
| `0x0C47BE` | dtc_P2610_wake_timer_judge_limit | u8 | 1 | same | **it** = 0 | `0x096B64` dtc_P2610_wake_timer_judge |
| `0x0C47C1` | wake_time_wake_timer_count_margin | u8 | 9 | same | [3694] >= **it** | `0x091944` leak_test_give_up_or_wake_again |
| `0x0C47C3` | p0441_active_test_limit | u8 | 0 | same | **it** = 0 | `0x085A10` p0441_active_test |
| `0x0C47C4` | leak_test_coldest_temp_limit | u8 | 0 | same | **it** = 90 | `0x09152C` leak_test_coldest_temp |
| `0x0C47C5` | leak_test_allowed_limit_high | u8 | 1 | same | **it** = 1 | `0x09155E` leak_test_allowed |
| `0x0C47C6` | leak_test_allowed_limit_low | u8 | 0 | same | **it** = 1<br>[AD03] = **it** | `0x09155E` leak_test_allowed<br>`0x091368` leak_test_start_up |
| `0x0C47C7` | leak_test_steps_limit_1 | u8 | 0 | same | **it** = 0 | `0x091AA4` leak_test_steps |
| `0x0C47C8` | key_on_pressure_mean_tank_pressure_key_on_limit | u8 | 20 | same | [2500] >= **it** | `0x06F968` key_on_pressure_mean_calc |
| `0x0C47C9` | dtc_P1449_tank_pressure_jump_p1449_bad_passes_limit | u8 | 2 | same | [96B8] >= **it** | `0x06F6E2` dtc_P1449_tank_pressure_jump |
| `0x0C47CA` | dtc_P1449_tank_pressure_jump_limit | u8 | 4 | same | ? >= **it** | `0x06F6E2` dtc_P1449_tank_pressure_jump |
| `0x0C47CB` | injector_codes_set_clear_injector_1_bad_count_limit | u8 | 10 | same | [A229] >= **it**<br>[A22A] >= **it**<br>[A22B] >= **it** | `0x07CCD0` injector_codes_set_clear |
| `0x0C47CC` | coil_code_report_coil_1_bad_count_limit | u8 | 10 | same | [A235] >= **it**<br>[A236] >= **it**<br>[A237] >= **it** | `0x07CF94` coil_code_report |
| `0x0C47CE` | starter_signal_high_test_p0617_signal_passes_limit | u16 | 469 | same | [A856] >= **it** | `0x08D1DE` starter_signal_high_test |
| `0x0C47D0` | starter_relay_high_test_starter_relay_high_passes_limit | u16 | 31 | same | [A842] >= **it** | `0x08CD78` starter_relay_high_test |
| `0x0C47D2` | throttle_duty_motor_duty_good_passes_limit | u16 | 125 | same | [A37C] >= **it** | `0x07FB7A` throttle_duty_check |
| `0x0C47D4` | throttle_duty_motor_duty_high_passes_limit | u16 | 125 | same | [A378] >= **it** | `0x07FB7A` throttle_duty_check |
| `0x0C47D6` | throttle_duty_motor_duty_high_passes_slow_limit | u16 | 313 | same | [A37A] >= **it** | `0x07FB7A` throttle_duty_check |
| `0x0C47DE` | throttle_supply_low_motor_supply_missing_passes_limit | u16 | 22 | same | [A384] >= **it** | `0x07FDBE` throttle_supply_low_check |
| `0x0C47E0` | throttle_supply_low_motor_supply_good_passes_limit | u16 | 125 | same | [A386] >= **it** | `0x07FDBE` throttle_supply_low_check |
| `0x0C47E2` | throttle_supply_stuck_motor_supply_stays_passes_limit | u16 | 38 | same | [A388] >= **it** | `0x07FE5C` throttle_supply_stuck_check |
| `0x0C47E4` | throttle_supply_stuck_motor_supply_off_passes_limit | u16 | 25 | same | [A38A] >= **it** | `0x07FE5C` throttle_supply_stuck_check |
| `0x0C47E6` | throttle_return_spring_test_result_return_spring_passes_fallen_limit | u16 | 3 | same | [A5DC] >= **it** | `0x08804A` throttle_return_spring_test_result |
| `0x0C47E8` | throttle_open_spring_test_result_open_spring_good_passes_limit | u16 | 0 | same | [A448] >= **it** | `0x082974` throttle_open_spring_test_result |
| `0x0C47EA` | throttle_stop_closed_stop_bad_passes_limit | u16 | 1 | same | [A368] >= **it** | `0x07F71A` throttle_stop_check |
| `0x0C47EC` | throttle_stop_closed_stop_good_passes_limit | u16 | 1 | same | [A36A] >= **it** | `0x07F71A` throttle_stop_check |
| `0x0C47EE` | throttle_sensor_main_high_P0123_p0123_bad_calls_limit | u16 | 6 | same | [AB80] >= **it**<br>[AB86] >= **it** | `0x08F328` throttle_sensor_main_high_P0123<br>`0x08F41C` main_sensor_low_check |
| `0x0C47F0` | throttle_sensor_main_high_P0123_p0123_bad_calls_kept_limit | u16 | 6 | same | [AB7E] >= **it**<br>[AB84] >= **it** | `0x08F328` throttle_sensor_main_high_P0123<br>`0x08F41C` main_sensor_low_check |
| `0x0C47F2` | throttle_sensor_main_high_P0123_p0123_high_calls_limit_1 | u16 | 6 | same | [AB7C] >= **it**<br>[AB82] >= **it** | `0x08F328` throttle_sensor_main_high_P0123<br>`0x08F41C` main_sensor_low_check |
| `0x0C47F4` | throttle_sensor_main_high_P0123_p0123_high_calls_limit_2 | u16 | 6 | same | [AB7C] >= **it**<br>[AB82] >= **it** | `0x08F328` throttle_sensor_main_high_P0123<br>`0x08F41C` main_sensor_low_check |
| `0x0C47F6` | p0223_adc_results_32_limit_high | u16 | 65523 | same | [4024] > **it** | `0x08F5B0` p0223_check |
| `0x0C47F8` | p0223_adc_results_32_limit_low | u16 | 0 | same | **it** > [4024] | `0x08F5B0` p0223_check |
| `0x0C47FA` | p0223_bad_calls_limit | u16 | 6 | same | [AB94] >= **it**<br>[AB9A] >= **it** | `0x08F5B0` p0223_check<br>`0x08F6C2` p0222_check |
| `0x0C47FC` | p0223_bad_calls_kept_limit | u16 | 6 | same | [AB92] >= **it**<br>[AB98] >= **it** | `0x08F5B0` p0223_check<br>`0x08F6C2` p0222_check |
| `0x0C47FE` | p0223_high_calls_limit_1 | u16 | 6 | same | [AB90] >= **it**<br>[AB96] >= **it** | `0x08F5B0` p0223_check<br>`0x08F6C2` p0222_check |
| `0x0C4800` | p0223_high_calls_limit_2 | u16 | 6 | same | [AB90] >= **it**<br>[AB96] >= **it** | `0x08F5B0` p0223_check<br>`0x08F6C2` p0222_check |
| `0x0C4802` | throttle_sensor_disagree_P2135_p2135_good_calls_limit_1 | u16 | 6 | same | [AB74] >= **it** | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4804` | throttle_sensor_disagree_P2135_p2135_good_calls_limit_2 | u16 | 6 | same | [AB74] >= **it** | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4806` | throttle_sensor_disagree_P2135_p2135_bad_calls_kept_limit | u16 | 53 | same | [AB70] >= **it** | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4808` | throttle_sensor_disagree_P2135_p2135_bad_calls_limit | u16 | 6 | same | [AB72] >= **it** | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C480A` | pedal1_high_judge_pedal1_not_high_passes_limit | u16 | 4 | same | [9590] >= **it** | `0x06C790` pedal1_high_judge |
| `0x0C480C` | pedal1_high_judge_pedal_1_too_high_passes_limit | u16 | 4 | same | [9592] >= **it** | `0x06C790` pedal1_high_judge |
| `0x0C480E` | pedal1_low_judge_pedal1_not_low_passes_limit | u16 | 13 | same | [9594] >= **it** | `0x06C80A` pedal1_low_judge |
| `0x0C4810` | pedal1_low_judge_pedal_1_too_low_passes_limit | u16 | 13 | same | [9596] >= **it** | `0x06C80A` pedal1_low_judge |
| `0x0C4812` | pedal2_high_judge_pedal2_not_high_passes_limit | u16 | 13 | same | [959C] >= **it** | `0x06C9B8` pedal2_high_judge |
| `0x0C4814` | pedal2_high_judge_pedal_2_too_high_passes_limit | u16 | 13 | same | [959E] >= **it** | `0x06C9B8` pedal2_high_judge |
| `0x0C4816` | pedal2_low_judge_pedal2_not_low_passes_limit | u16 | 13 | same | [95A0] >= **it** | `0x06CA32` pedal2_low_judge |
| `0x0C4818` | pedal2_low_judge_pedal_2_too_low_passes_limit | u16 | 13 | same | [95A2] >= **it** | `0x06CA32` pedal2_low_judge |
| `0x0C481A` | pedal_compare_counters_pedal_sensors_agree_passes_limit | u16 | 15 | same | [9580] >= **it** | `0x06C4A2` pedal_compare_counters |
| `0x0C481C` | pedal_compare_counters_pedal_sensors_differ_passes_limit | u16 | 15 | same | [9582] >= **it** | `0x06C4A2` pedal_compare_counters |
| `0x0C481E` | double_values_sum_and_test_double_values_bad_count_limit | u16 | 16 | same | [A59A] >= **it** | `0x08641C` double_values_sum_and_test |
| `0x0C4820` | double_values_sum_and_test_double_values_good_count_limit | u16 | 63 | same | [A598] >= **it** | `0x08641C` double_values_sum_and_test |
| `0x0C4822` | rom_sum_while_running_rom_region_bad_checks_limit | u16 | 32 | same | [A5D6] >= **it** | `0x087D28` rom_sum_while_running |
| `0x0C4824` | rom_sum_while_running_rom_region_good_checks_limit | u16 | 125 | same | [A5D4] >= **it** | `0x087D28` rom_sum_while_running |
| `0x0C4826` | throttle_reading_pair_limit | u16 | 98 | same | 0x0BDD88() >= **it** | `0x08F864` throttle_reading_pair_check |
| `0x0C4828` | throttle_reading_pair_throttle_counts_magnified_limit | u16 | 781 | same | [6244] > **it** | `0x08F864` throttle_reading_pair_check |
| `0x0C482A` | throttle_reading_pair_p060b_bad_calls_limit | u16 | 6 | same | [ABA6] >= **it** | `0x08F864` throttle_reading_pair_check |
| `0x0C482C` | throttle_reading_pair_p060b_bad_calls_kept_limit | u16 | 6 | same | [ABA4] >= **it** | `0x08F864` throttle_reading_pair_check |
| `0x0C482E` | throttle_reading_pair_p060b_good_calls_limit_1 | u16 | 6 | same | [ABA8] >= **it** | `0x08F864` throttle_reading_pair_check |
| `0x0C4830` | throttle_reading_pair_p060b_good_calls_limit_2 | u16 | 6 | same | [ABA8] >= **it** | `0x08F864` throttle_reading_pair_check |
| `0x0C4832` | torque_self_test_26_torque_self_test_bad_count_limit | u16 | 16 | same | [A2A2] >= **it** | `0x07E31C` torque_self_test_26 |
| `0x0C4834` | torque_self_test_26_torque_self_test_good_count_limit | u16 | 63 | same | [A2A0] >= **it** | `0x07E31C` torque_self_test_26 |
| `0x0C4838` | call_count_answer_program_steps_wrong_calls_limit | u16 | 63 | same | [979A] >= **it** | `0x0717EC` call_count_answer |
| `0x0C483A` | call_count_answer_program_steps_right_calls_limit | u16 | 250 | same | [9798] >= **it** | `0x0717EC` call_count_answer |
| `0x0C4856` | u0073_judge_u0073_good_passes_limit | u16 | 16 | same | [95DA] >= **it**<br>[95DC] >= **it**<br>[95DE] >= **it** | `0x06D27A` u0073_judge<br>`0x06D2DE` u0122_u0416_judge |
| `0x0C4858` | output_chip_silent_output_chip_silent_passes_limit | u16 | 20 | same | [A43E] >= **it**<br>[A440] >= **it** | `0x0825E8` output_chip_silent_check |
| `0x0C485A` | p0068_low_count_p0068_low_passes_limit | u16 | 78 | same | [A57A] >= **it** | `0x085DE8` p0068_low_count |
| `0x0C485C` | p0068_high_count_p0068_high_passes_limit | u16 | 78 | same | [A57C] >= **it** | `0x085E5C` p0068_high_count |
| `0x0C485E` | p0068_high_count_manifold_pressure_raw_limit | u16 | 30933 | same | [4040] >= **it** | `0x085E5C` p0068_high_count |
| `0x0C4860` | p0068_low_count_manifold_pressure_raw_limit | u16 | 13107 | same | [4040] >= **it** | `0x085DE8` p0068_low_count |
| `0x0C4862` | p0111_allowed_p0111_speed_ok_passes_limit_1 | u16 | 1 | same | [A870] >= **it** or 1 | `0x08D5EE` p0111_allowed |
| `0x0C4864` | p0111_allowed_p0111_speed_ok_passes_limit_2 | u16 | 1 | same | [A870] >= 1 or **it** | `0x08D5EE` p0111_allowed |
| `0x0C4866` | p0116_allowed_key_on_passes_limit | u16 | 7500 | same | [2334] >= **it** | `0x08FEB6` p0116_allowed |
| `0x0C4868` | p0116_judge_p0116_bad_passes_limit | u16 | 4 | same | [ABDC] >= **it**<br>[ABDE] >= **it** | `0x08FF28` p0116_judge |
| `0x0C486A` | catalyst_cut_wait_limit | u16 | 313 | same | [98DE] >= **it** | `0x07396E` catalyst_cut_wait |
| `0x0C486C` | cat_monitor_misfire_mon_event_count_400_limit | u16 | 65535 | same | [9FA8] >= **it** | `0x073A74` cat_monitor_permit |
| `0x0C486E` | catalyst_test_measuring_flag_limit_2 | u16 | 31 | same | [98DA] >= **it** | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4870` | catalyst_test_measuring_flag_limit_3 | u16 | 31 | same | [98D8] >= **it** | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4872` | catalyst_test_measuring_flag_vapour_valve_open_passes_limit | u16 | 5 | same | [6A22] >= **it** | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4874` | catalyst_passes_count_catalyst_measuring_run_limit | u16 | 313 | same | [98DC] > **it** | `0x073F26` catalyst_passes_count |
| `0x0C4876` | catalyst_test_normal_catalyst_test_passes_needed_value | u16 | 313 | same | [9894] = **it** | `0x0734E6` catalyst_test_normal |
| `0x0C4878` | catalyst_test_service_catalyst_test_passes_needed_value | u16 | 156 | same | [9894] = **it** | `0x0737F4` catalyst_test_service |
| `0x0C487A` | catalyst_test_normal_rear_fall_passes_limit | u16 | 0 | same | [A48A] >= **it** | `0x0734E6` catalyst_test_normal |
| `0x0C487C` | catalyst_rear_fall_time_cut_lean_passes_limit | u16 | 78 | same | [A3E0] >= **it** | `0x0742C4` catalyst_rear_fall_time |
| `0x0C487E` | catalyst_rear_fall_time_margin | u16 | 0 | same | (([9844] - table 0AB4D4) - **it**) >= 0<br>[9846] = (([9844] - table 0AB4D4) - **it**) | `0x0742C4` catalyst_rear_fall_time |
| `0x0C4880` | catalyst_measuring_catalyst_measuring_passes_limit | u16 | 38 | same | [9896] >= **it** | `0x0745FE` catalyst_measuring_step |
| `0x0C4882` | cat_monitor_run_passes_limit | u16 | 0 | same | [67EC] >= **it** | `0x073A74` cat_monitor_permit |
| `0x0C4894` | misfire1000_similar_passed_misfire1000_similar_bad_limit | u16 | 17 | same | [9FBA] >= **it** | `0x07BE30` misfire1000_similar_passed |
| `0x0C4898` | misfire_signal_misfire_windows_since_start_limit_1 | u16 | 50 | same | [9FA0] > 50 or **it** | `0x0764EE` misfire_signal_writer |
| `0x0C489A` | misfire_signal_misfire_windows_since_start_limit_2 | u16 | 50 | same | [9FA0] > **it** or 50 | `0x0764EE` misfire_signal_writer |
| `0x0C489C` | misfire_signal_misfire_windows_since_start_limit_3 | u16 | 50 | same | [9FA0] > 50 or **it** | `0x0764EE` misfire_signal_writer |
| `0x0C489E` | misfire_signal_misfire_windows_since_start_limit_4 | u16 | 50 | same | [9FA0] > **it** or 50 | `0x0764EE` misfire_signal_writer |
| `0x0C48A0` | misfire_conditions_run_passes_limit | u16 | 0 | same | [67EC] >= **it** | `0x077774` misfire_conditions |
| `0x0C48A2` | misfire_start_values_misfire_start_delay_value | u16 | 16 | same | [9FA2] = **it**<br>returns **it** or ([9FC7] + -1) or [9FC7] | `0x074A82` misfire_start_values<br>`0x077868` misfire_delay_reload |
| `0x0C48A4` | misfire_load_steady_run_passes_limit | u16 | 625 | same | [67EC] >= **it** | `0x07737E` misfire_load_steady |
| `0x0C48A6` | misfire_start_stumble_flag_start_stumble_passes_limit_1 | u16 | 115 | same | [67F0] >= **it** or 115 | `0x078404` misfire_start_stumble_flag |
| `0x0C48A8` | misfire_start_stumble_flag_start_stumble_passes_limit_2 | u16 | 115 | same | [67F0] >= 115 or **it** | `0x078404` misfire_start_stumble_flag |
| `0x0C48AA` | misfire_first_window_discard_misfire_mon_event_count_400_limit_1 | u16 | 90 | same | [9FA8] >= **it** or 90 | `0x0798B0` misfire_first_window_discard |
| `0x0C48AC` | misfire_first_window_discard_misfire_mon_event_count_400_limit_2 | u16 | 90 | same | [9FA8] >= 90 or **it** | `0x0798B0` misfire_first_window_discard |
| `0x0C48AE` | misfire_learn_allowed_run_passes_limit | u16 | 2500 | same | [67EC] >= **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C48B0` | misfire_learn_allowed_vapour_valve_open_passes_limit | u16 | 20 | same | [6A22] >= **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C48B2` | misfire_learn_allowed_misfire_switches_same_passes_limit | u16 | 16 | same | [A208] >= **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C48B4` | misfire_start_values_misfire_learn_wait_left_value | u16 | 31 | same | [9FAC] = **it** | `0x074A82` misfire_start_values |
| `0x0C48B6` | misfire200_similar_passed_misfire200_similar_bad_limit | u16 | 20 | same | [9FB6] >= **it** | `0x07BBAE` misfire200_similar_passed |
| `0x0C48B8` | misfire_kept_values_reset_misfire_test_cylinder_length_value | u16 | 0 | same | [2BFE] = **it** | `0x074C7E` misfire_kept_values_reset |
| `0x0C48BA` | misfire_kept_values_reset_misfire_test_injector_length_value | u16 | 3000 | same | [2BFC] = **it** | `0x074C7E` misfire_kept_values_reset |
| `0x0C48BC` | p219a_conditions_run_passes_limit | u16 | 15000 | same | [67EC] >= **it** | `0x07D620` p219a_conditions |
| `0x0C48BE` | p219a_conditions_p219a_purge_passes_limit | u16 | 125 | same | [A296] >= **it** | `0x07D620` p219a_conditions |
| `0x0C48C0` | p219a_conditions_vapour_valve_open_passes_limit | u16 | 20 | same | [6A22] >= **it** | `0x07D620` p219a_conditions |
| `0x0C48C2` | p219a_conditions_p219a_switch_wait_value | u16 | 31 | same | [A298] = **it** | `0x07D620` p219a_conditions |
| `0x0C48C4` | rec159_window_count_coast_p219a_window_count_limit | u16 | 900 | same | [A26C] >= **it**<br>[A26C] = **it** | `0x07DA1C` rec159_window_count_coast<br>`0x07DC88` rec159_window_decide |
| `0x0C48C6` | rec159_window_count_drive_p219a_driving_window_count_limit | u16 | 2000 | same | [A26E] >= **it**<br>[A26E] = **it** | `0x07DAB4` rec159_window_count_drive<br>`0x07DC88` rec159_window_decide |
| `0x0C48C8` | rec159_window_decide_limit_1 | u16 | 8 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48CA` | rec159_window_decide_limit_2 | u16 | 8 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48CC` | rec159_window_decide_limit_3 | u16 | 113 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48CE` | rec159_window_decide_limit_4 | u16 | 65535 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48D0` | rec159_window_decide_limit_5 | u16 | 18 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48D2` | rec159_window_decide_limit_6 | u16 | 18 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48D4` | rec159_window_decide_limit_7 | u16 | 127 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48D6` | rec159_window_decide_limit_8 | u16 | 65535 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C48D8` | p0172_count_vapour_valve_open_passes_limit | u16 | 20 | same | [6A22] >= **it** | `0x071D14` p0172_count_permit |
| `0x0C48DA` | vapour_pause_on_trim_vapour_valve_hold_off_passes_value | u16 | 703 | same | [97AC] = **it**<br>returns **it** or ([97AC] + -1) or [97AC] | `0x0724C8` vapour_pause_on_trim |
| `0x0C48DC` | front_stuck_test_min_run_passes | u16 | 7500 | same | [67EC] >= **it** | `0x06665E` front_stuck_conditions |
| `0x0C48DE` | front_stuck_conditions_vapour_valve_open_passes_limit | u16 | 19 | same | [6A22] >= **it** | `0x06665E` front_stuck_conditions |
| `0x0C48E0` | front_o2_data_conditions_limit_1 | u16 | 125 | same | [951C] >= **it**<br>[951E] >= **it** | `0x067D18` front_o2_data_conditions |
| `0x0C48E2` | front_o2_conditions_pack_run_passes_limit_high | u16 | 5000 | same | [67EC] >= **it** or 0 | `0x067B38` front_o2_conditions_pack |
| `0x0C48E4` | front_o2_conditions_pack_run_passes_limit_low | u16 | 0 | same | [67EC] >= 5000 or **it** | `0x067B38` front_o2_conditions_pack |
| `0x0C48E6` | front_o2_data_conditions_limit_2 | u16 | 0 | same | [9520] >= **it** | `0x067D18` front_o2_data_conditions |
| `0x0C48E8` | front_o2_conditions_pack_no_cut_passes_front_delay_limit | u16 | 375 | same | [94D0] >= **it** | `0x067B38` front_o2_conditions_pack |
| `0x0C48EA` | front_o2_data_conditions_limit_3 | u16 | 375 | same | ? >= **it** | `0x067D18` front_o2_data_conditions |
| `0x0C48EC` | front_o2_data_conditions_limit_4 | u16 | 375 | same | ? >= **it** | `0x067D18` front_o2_data_conditions |
| `0x0C48EE` | front_o2_conditions_pack_task9_passes_since_start_limit_1 | u16 | 0 | same | [67E8] >= **it** or 0 | `0x067B38` front_o2_conditions_pack |
| `0x0C48F0` | front_o2_conditions_pack_task9_passes_since_start_limit_2 | u16 | 0 | same | [67E8] >= 0 or **it** | `0x067B38` front_o2_conditions_pack |
| `0x0C48F2` | o2mon_lambda_copies_limit | u16 | 15 | same | ([945C] + 1) >= **it** | `0x0680C0` o2mon_lambda_copies |
| `0x0C48F4` | o2mon_drive_data_conditions_vapour_valve_open_passes_limit | u16 | 20 | same | [6A22] >= **it** | `0x068304` o2mon_drive_data_conditions |
| `0x0C48F6` | o2mon_drive_data_conditions_front_data_valve_closed_limit | u16 | 1 | same | [94D2] >= **it** or 0 | `0x068304` o2mon_drive_data_conditions |
| `0x0C48F8` | o2mon_drive_data_conditions_front_data_load_steady_limit | u16 | 125 | same | [94D4] >= **it** | `0x068304` o2mon_drive_data_conditions |
| `0x0C48FA` | o2mon_drive_data_conditions_no_cut_passes_front_slow_limit | u16 | 375 | same | [94D6] >= **it** | `0x068304` o2mon_drive_data_conditions |
| `0x0C48FC` | front_sharp_sums_front_sharp_calls_limit_high | u16 | 11250 | same | [945E] >= **it** or 750 | `0x0685C0` front_sharp_sums |
| `0x0C48FE` | front_sharp_sums_front_sharp_calls_limit_low | u16 | 750 | same | [945E] >= 11250 or **it** | `0x0685C0` front_sharp_sums |
| `0x0C4900` | front_o2_verdict_front_sharp_calls_used_limit_high | u16 | 11250 | same | [9460] >= **it** or 750<br>[94D8] = **it** or 750<br>returns 240 or **it** or 750 | `0x06A61C` front_o2_verdict<br>`0x06867A` o2mon_sharpness_and_movement |
| `0x0C4902` | front_o2_verdict_front_sharp_calls_used_limit_low | u16 | 750 | same | [9460] >= 11250 or **it**<br>[94D8] = 11250 or **it**<br>returns 240 or 11250 or **it** | `0x06A61C` front_o2_verdict<br>`0x06867A` o2mon_sharpness_and_movement |
| `0x0C4904` | o2mon_turn_dwell_front_rich_turns_limit_high | u16 | 50 | same | [946E] >= **it** or 1<br>[9470] >= **it** or 1 | `0x068972` o2mon_turn_dwell |
| `0x0C4906` | o2mon_turn_dwell_front_rich_turns_limit_low | u16 | 1 | same | [946E] >= 50 or **it**<br>[9470] >= 50 or **it** | `0x068972` o2mon_turn_dwell |
| `0x0C4908` | o2mon_turn_dwell_limit_high | u16 | 10 | same | [946A] >= **it** or 3 | `0x068972` o2mon_turn_dwell |
| `0x0C490A` | o2mon_turn_dwell_limit_low | u16 | 3 | same | [946A] >= 10 or **it** | `0x068972` o2mon_turn_dwell |
| `0x0C490C` | o2mon_side_time_compare_limit_low | u16 | 500 | same | [947E] >= **it** | `0x068F62` o2mon_rise_fall_time_compare |
| `0x0C490E` | o2mon_side_time_compare_limit_high | u16 | 37500 | same | [947E] > **it** | `0x068F62` o2mon_rise_fall_time_compare |
| `0x0C4910` | front_o2_test_gate_run_passes_limit | u16 | 5000 | same | [67EC] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4912` | front_o2_test_conditions_fast_enough_passes_front_limit | u16 | 625 | same | [94DA] >= **it** | `0x069158` front_o2_test_conditions |
| `0x0C4914` | front_o2_test_conditions_front_test_rpm_airflow_limit | u16 | 94 | same | [94DC] >= **it** | `0x069158` front_o2_test_conditions |
| `0x0C4916` | front_o2_test_conditions_front_test_catalyst_passes_limit | u16 | 1875 | same | [94DE] >= **it** | `0x069158` front_o2_test_conditions |
| `0x0C4918` | front_o2_test_gate_limit_2 | u16 | 5313 | same | [952A] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C491A` | front_o2_test_conditions_steady_load_passes_front_limit | u16 | 0 | same | [94E0] >= **it** | `0x069158` front_o2_test_conditions |
| `0x0C491C` | front_o2_test_gate_front_test_closed_loop_limit | u16 | 47 | same | [952C] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C491E` | front_o2_test_conditions_front_test_valve_passes_limit | u16 | 0 | same | [94E2] >= **it** | `0x069158` front_o2_test_conditions |
| `0x0C4920` | front_o2_test_gate_limit_3 | u16 | 938 | same | [952E] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4922` | front_o2_test_gate_limit_4 | u16 | 31 | same | [9530] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4924` | front_o2_test_gate_limit_5 | u16 | 938 | same | [9532] >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4926` | front_o2_test_gate_limit_6 | u16 | 78 | same | ? >= **it** | `0x0693EC` front_o2_test_gate |
| `0x0C4928` | front_o2_swing_middle_prepare_run_passes_limit | u16 | 7500 | same | [67EC] >= **it** | `0x069856` front_o2_swing_middle_prepare |
| `0x0C492A` | o2test_afc_step_hold_limit_1 | u16 | 0 | same | ? >= **it**<br>**it** or ([9486] + -1) >= 0<br>[9486] = 0 or **it** or ([9486] + -1) | `0x0699AC` o2test_afc_step_hold |
| `0x0C492C` | o2test_afc_step_hold_limit_2 | u16 | 0 | same | ? >= **it**<br>[9486] = **it** or 0 or ([9486] + -1) | `0x0699AC` o2test_afc_step_hold |
| `0x0C492E` | front_o2_test_square_wave_limit_high | u16 | 125 | same | ? > ?<br>? >= **it** | `0x069A56` front_o2_test_square_wave |
| `0x0C4930` | o2test_centre_correction_limit | u16 | 125 | same | ? >= **it** | `0x069D38` o2test_centre_correction |
| `0x0C4932` | o2test_mean_flow_rpm_a_limit | u16 | 63 | same | ? >= **it** | `0x069EDE` o2test_mean_flow_rpm_a |
| `0x0C4934` | front_o2_test_done_limit_high | u16 | 65535 | same | ? >= **it** | `0x06A568` front_o2_test_done |
| `0x0C4936` | front_o2_verdict_front_o2_delay_b_limit_low | u16 | 53 | same | [94A0] > **it** or 1250<br>[9498] > **it** or 1250 | `0x06A61C` front_o2_verdict |
| `0x0C4938` | front_o2_verdict_front_o2_delay_b_limit_high | u16 | 1250 | same | [94A0] > 53 or **it**<br>[9498] > 53 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C493A` | dtc_P0134_front_o2_cold_limit_low | u16 | 39 | same | [9574] >= **it** | `0x06C2A8` dtc_P0134_front_o2_cold |
| `0x0C493C` | dtc_P0134_front_o2_cold_limit_high | u16 | 281 | same | [9576] >= **it** | `0x06C2A8` dtc_P0134_front_o2_cold |
| `0x0C493E` | front_heater_line_judge_p0031_wrong_passes_limit | u16 | 250 | same | [9548] > **it** | `0x06B978` front_heater_line_judge |
| `0x0C4940` | front_heater_line_judge_p0032_wrong_passes_limit | u16 | 500 | same | [954A] > **it** | `0x06B978` front_heater_line_judge |
| `0x0C4942` | p0140_permit_a_p0140_high_half_passes_limit | u16 | 3125 | same | [A3EC] >= **it**<br>[A3EE] >= **it** | `0x080E92` p0140_permit_a<br>`0x081240` p0140_permit_b |
| `0x0C4944` | rear_o2_test_misfire_mon_event_count_400_limit | u16 | 65535 | same | [9FA8] >= **it** | `0x08054A` rear_o2_test_permit |
| `0x0C4946` | p0140_low_arm_cut_lean_passes_limit | u16 | 78 | same | [A3E0] >= **it** | `0x081038` p0140_highest_arm |
| `0x0C4948` | rear_fall_allowed_rear_heater_warm_passes_limit | u16 | 2813 | same | [A48C] >= **it** | `0x082CF4` rear_fall_allowed |
| `0x0C494A` | rear_fall_allowed_rear_heater_on_passes_limit | u16 | 0 | same | [A48E] >= **it** | `0x082CF4` rear_fall_allowed |
| `0x0C494C` | rear_heater_warm_timer_cut_lean_passes_limit | u16 | 62500 | same | [A3E0] >= **it** | `0x082BA6` rear_heater_warm_timer |
| `0x0C494E` | rear_heater_warm_timer_limit | u16 | 62500 | same | [A490] >= **it** | `0x082BA6` rear_heater_warm_timer |
| `0x0C4950` | exhaust_temp_step1_seconds_since_start_limit_1 | u16 | 0 | same | [67EE] >= **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C4952` | exhaust_temp_step1_exhaust_temp_settling_passes_limit | u16 | 0 | same | [A4B6] >= **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C4954` | exhaust_temp_step1_seconds_since_start_limit_2 | u16 | 0 | same | [67EE] >= **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C4956` | exhaust_temp_step1_exhaust_temp_cut_passes_limit | u16 | 78 | same | [A492] >= **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C4958` | exhaust_temp_step1_seconds_since_start_limit_3 | u16 | 0 | same | [67EE] > **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C495A` | exhaust_temp_step1_exhaust_temp_warming_passes_limit | u16 | 0 | same | [A4C2] >= **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C495C` | exhaust_temp_step2_seconds_since_start_limit | u16 | 0 | same | [67EE] >= **it** | `0x0831AC` exhaust_temp_step2 |
| `0x0C495E` | exhaust_temp_step3_seconds_since_start_limit_high | u16 | 313 | same | [67EE] >= **it** | `0x0832F8` exhaust_temp_step3 |
| `0x0C4960` | exhaust_temp_step3_seconds_since_start_limit_low | u16 | 0 | same | [67EE] >= **it** | `0x0832F8` exhaust_temp_step3 |
| `0x0C4962` | rear_fall_arm_cut_lean_passes_limit | u16 | 78 | same | [A3E0] >= **it** | `0x08356C` rear_fall_arm |
| `0x0C4964` | rear_fall_verdict_rear_fall_passes_limit_low | u16 | 26 | same | [A48A] > **it** or 63<br>[A4A0] = word(**it**) or word(**it** or 63) | `0x0836CE` rear_fall_verdict |
| `0x0C4966` | rear_fall_verdict_rear_fall_passes_limit_high | u16 | 63 | same | [A48A] > 26 or **it**<br>[A4A0] = word(26) or word(26 or **it**) | `0x0836CE` rear_fall_verdict |
| `0x0C4968` | rear_rise_allowed_rear_rise_heater_warm_passes_limit | u16 | 0 | same | [A4EC] >= **it** | `0x083ADC` rear_rise_allowed |
| `0x0C496A` | rear_rise_allowed_rear_rise_heater_on_passes_limit | u16 | 0 | same | [A4EE] >= **it** | `0x083ADC` rear_rise_allowed |
| `0x0C496C` | rear_rise_arm_cut_lean_passes_limit | u16 | 78 | same | [A3E0] >= **it** | `0x083EC0` rear_rise_arm |
| `0x0C496E` | rear_rise_give_up_limit | u16 | 78 | same | [A4F2] >= **it** | `0x083F8E` rear_rise_give_up |
| `0x0C4970` | rear_rise_verdict_rear_rise_passes_limit | u16 | 65535 | same | [A4D2] > **it**<br>[A4DE] = word(**it**) or word(?) | `0x08406E` rear_rise_verdict |
| `0x0C4972` | rear_rise_verdict_rear_rise_passes_still_low_limit | u16 | 1875 | same | [A4F4] >= **it**<br>[A4F6] >= **it** | `0x08406E` rear_rise_verdict |
| `0x0C4976` | rear_stuck_rich_arm_rear_cut_plain_fuel_passes_limit | u16 | 156 | same | [A516] >= **it** | `0x08447A` rear_stuck_rich_arm |
| `0x0C4978` | rear_stuck_rich_rebound_rear_cut_pass_count_limit_1 | u16 | 16 | same | [A508] > **it** or 16 | `0x08477C` rear_stuck_rich_rebound |
| `0x0C497A` | rear_stuck_rich_rebound_rear_cut_pass_count_limit_2 | u16 | 16 | same | [A508] > 16 or **it** | `0x08477C` rear_stuck_rich_rebound |
| `0x0C497C` | rear_stuck_rich_verdict_rear_cut_pass_count_limit_high | u16 | 156 | same | [A508] > **it** or 94 | `0x084870` rear_stuck_rich_verdict |
| `0x0C497E` | rear_stuck_rich_verdict_rear_cut_pass_count_limit_low | u16 | 94 | same | [A508] > 156 or **it** | `0x084870` rear_stuck_rich_verdict |
| `0x0C4980` | rear_stuck_rich_verdict_limit_low | u16 | 125 | same | [A50A] > **it** or 250<br>[A514] = word(**it**) or word(**it** or 250) | `0x084870` rear_stuck_rich_verdict |
| `0x0C4982` | rear_stuck_rich_verdict_limit_high | u16 | 250 | same | [A50A] > 125 or **it**<br>[A514] = word(125) or word(125 or **it**) | `0x084870` rear_stuck_rich_verdict |
| `0x0C4984` | rear_stuck_lean_arm_rear_cut_pass_count_limit_high | u16 | 156 | same | [A508] > **it** or 94 | `0x084B1A` rear_stuck_lean_arm |
| `0x0C4986` | rear_stuck_lean_arm_rear_cut_pass_count_limit_low | u16 | 94 | same | [A508] > 156 or **it** | `0x084B1A` rear_stuck_lean_arm |
| `0x0C4988` | rear_stuck_lean_verdict_limit_1 | u16 | 3750 | same | [A524] > **it** or 3750<br>[A52A] = **it** or 3750 | `0x084CD4` rear_stuck_lean_verdict |
| `0x0C498A` | rear_stuck_lean_verdict_limit_2 | u16 | 3750 | same | [A524] > 3750 or **it**<br>[A52A] = 3750 or **it** | `0x084CD4` rear_stuck_lean_verdict |
| `0x0C498C` | rear_o2_test_limit | u16 | 156 | same | [A3BC] >= **it**<br>[A3BE] >= **it** | `0x08054A` rear_o2_test_permit |
| `0x0C498E` | p0138_report_limit | u16 | 39 | same | [A3C0] >= **it** | `0x0806BC` p0138_report |
| `0x0C4990` | p0137_verdict_limit_1 | u16 | 313 | same | [A3C4] >= **it** | `0x0808C2` p0137_verdict |
| `0x0C4992` | p0137_verdict_limit_2 | u16 | 313 | same | [A3C6] >= **it** | `0x0808C2` p0137_verdict |
| `0x0C4994` | p0137_verdict_limit_3 | u16 | 2344 | same | [A3C8] >= **it** | `0x0808C2` p0137_verdict |
| `0x0C4996` | p0137_verdict_p0137_heater_on_passes_limit | u16 | 391 | same | [A3C2] >= **it** | `0x0808C2` p0137_verdict |
| `0x0C4998` | p0137_zone_after_cut_p0137_passes_since_cut_began_limit | u16 | 203 | same | [A3B4] > **it** | `0x08081C` p0137_zone_after_cut |
| `0x0C499A` | p0137_zone_bit4_limit | u16 | 469 | same | [A3CE] >= **it** | `0x080876` p0137_zone_bit4 |
| `0x0C499C` | rear_heater_codes_report_limit_high | u16 | 1250 | same | [A42C] > **it** | `0x08245C` rear_heater_codes_report |
| `0x0C499E` | rear_heater_codes_report_limit_low | u16 | 320 | same | [A42E] > **it** | `0x08245C` rear_heater_codes_report |
| `0x0C49A0` | p0141_allowed_run_passes_limit | u16 | 125 | same | [67EC] >= **it** | `0x08204C` p0141_allowed |
| `0x0C49A2` | p0141_verdict_p0141_passes_limit | u16 | 2500 | same | [A428] > **it** | `0x0820D0` p0141_verdict |
| `0x0C49A4` | idle_code_conditions_seconds_since_start_1024ms_limit | u16 | 10 | same | [67EA] >= **it** | `0x07F106` idle_code_conditions |
| `0x0C49A6` | idle_code_conditions_idle_code_no_anti_stall_limit | u16 | 23 | same | [A35E] >= **it** | `0x07F106` idle_code_conditions |
| `0x0C49A8` | p0128_difference_sums_p0128_sum_ms_factor | u16 | 156 | same | [A8C0] > (**it** * 192 + 0) | `0x08E964` p0128_difference_sums |
| `0x0C49AA` | maf_check_counters_maf_low_under_load_passes_limit | u16 | 78 | same | [955A] >= **it** | `0x06BC5C` maf_check_counters |
| `0x0C49AC` | maf_check_counters_maf_sensor_counts_limit_1 | u16 | 19661 | same | [4042] >= **it** | `0x06BC5C` maf_check_counters |
| `0x0C49AE` | maf_check_counters_maf_high_at_idle_passes_limit | u16 | 78 | same | [955E] >= **it**<br>[955C] >= **it** | `0x06BC5C` maf_check_counters |
| `0x0C49B0` | maf_check_counters_maf_sensor_counts_limit_2 | u16 | 25559 | same | [4042] >= **it** | `0x06BC5C` maf_check_counters |
| `0x0C49B2` | maf_check_counters_maf_sensor_counts_limit_3 | u16 | 22282 | same | [4042] >= **it** | `0x06BC5C` maf_check_counters |
| `0x0C49B4` | maf_check_counters_test_mode_maf_low_passes_service_limit | u16 | 78 | same | [9560] >= **it** | `0x06BE98` maf_check_counters_test_mode |
| `0x0C49B6` | maf_check_counters_test_mode_maf_sensor_counts_limit_low | u16 | 19661 | same | [4042] >= **it** | `0x06BE98` maf_check_counters_test_mode |
| `0x0C49B8` | maf_check_counters_test_mode_maf_high_passes_service_limit | u16 | 78 | same | [9562] >= **it** | `0x06BE98` maf_check_counters_test_mode |
| `0x0C49BA` | maf_check_counters_test_mode_maf_sensor_counts_limit_high | u16 | 32768 | same | [4042] >= **it** | `0x06BE98` maf_check_counters_test_mode |
| `0x0C49BC` | cam_track_mon_enable_steady_cam_track_mon_steady_count_limit | u16 | 47 | same | [AC60] >= **it** | `0x090966` cam_track_mon_enable_steady |
| `0x0C49BE` | cam_track_mon_single_error_test_limit_1 | u16 | 313 | same | ? >= **it** | `0x090B38` cam_track_mon_single_error_test |
| `0x0C49C0` | cam_track_mon_single_error_test_limit_2 | u16 | 16 | same | ? >= **it** | `0x090B38` cam_track_mon_single_error_test |
| `0x0C49C2` | cam_track_mon_limits_cam_follow_window_passes_value_low | u16 | 313 | same | [AC00] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C49C4` | cam_track_mon_limits_cam_follow_window_passes_value_high | u16 | 469 | same | [AC00] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C49C6` | cam_rest_mon_enable_seconds_since_start_limit | u16 | 59 | same | [67EE] >= **it** | `0x06E8E0` cam_rest_mon_enable |
| `0x0C49C8` | cam_rest_mon_enable_power_steering_same_passes_limit | u16 | 375 | same | [9688] >= **it**<br>[968A] >= **it** | `0x06E8E0` cam_rest_mon_enable |
| `0x0C49CA` | cam_rest_mon_cam_still_limit_high | u16 | 375 | same | [968C] >= **it**<br>[968E] >= **it** | `0x06EA58` cam_rest_mon_cam_still |
| `0x0C49CC` | cam_rest_mon_vs_learned_limit_high | u16 | 2500 | same | [9690] >= **it** | `0x06EBBE` cam_rest_mon_vs_learned |
| `0x0C49CE` | cam_rest_mon_window_limit_1 | u16 | 2500 | same | [9692] >= **it** | `0x06EC64` cam_rest_mon_window |
| `0x0C49D0` | cam_rest_mon_window_limit_2 | u16 | 125 | same | [9694] >= **it** | `0x06EC64` cam_rest_mon_window |
| `0x0C49D2` | cam_rest_angle_learn_limit_1 | u16 | 625 | same | [9678] >= **it** | `0x06EDC6` cam_rest_angle_learn |
| `0x0C49D4` | fuel_pump_relay_p0230_run_passes_limit | u16 | 22500 | same | [67EC] >= **it** | `0x0718C8` fuel_pump_relay_p0230 |
| `0x0C49D6` | p2431_allowed_air_pump_off_passes_limit | u16 | 93 | same | [2F80] > **it** | `0x0860B2` p2431_allowed |
| `0x0C49D8` | air_pump_pressure_rise_air_pump_off_passes_limit_no2 | u16 | 94 | same | [2F80] > **it** | `0x089340` air_pump_pressure_rise_since_start |
| `0x0C49DA` | p0410_pressure_rise_p0410_poor_passes_limit | u16 | 88 | same | [A7DE] >= **it**<br>[A7E0] >= **it** | `0x08942E` p0410_pressure_rise |
| `0x0C49DC` | p0410_pressure_rise_seconds_since_start_limit | u16 | 20 | same | [67EE] > **it** | `0x08942E` p0410_pressure_rise |
| `0x0C49DE` | p0410_pressure_rise_p0410_pump_passes_limit | u16 | 63 | same | [A7DA] >= **it** | `0x08942E` p0410_pressure_rise |
| `0x0C49E0` | p0410_pressure_rise_p0410_airflow_passes_limit | u16 | 63 | same | [A7DC] >= **it** | `0x08942E` p0410_pressure_rise |
| `0x0C49E2` | air_pump_condition_a_air_valve_test_airflow_limit | u16 | 31 | same | [A7E4] >= **it** | `0x089678` air_pump_condition_a |
| `0x0C49E4` | air_pump_condition_a_air_pump_passes_on_limit | u16 | 625 | same | [2F64] > **it** | `0x089678` air_pump_condition_a |
| `0x0C49E6` | air_pump_condition_a_air_pump_passes_over_25gs_limit | u16 | 125 | same | [2F68] > **it** | `0x089678` air_pump_condition_a |
| `0x0C49E8` | air_pump_condition_a_air_pump_passes_over_40gs_limit | u16 | 125 | same | [2F6C] > **it** | `0x089678` air_pump_condition_a |
| `0x0C49EA` | air_pump_condition_a_air_pump_passes_over_15v_limit | u16 | 125 | same | [2F70] > **it** | `0x089678` air_pump_condition_a |
| `0x0C49EC` | air_pump_condition_a_air_valve_test_no_cut_passes_limit | u16 | 31 | same | [A7E2] >= **it** | `0x089678` air_pump_condition_a |
| `0x0C49EE` | air_pump_condition_b_air_pulse_test_passes_limit | u16 | 16 | same | [A7E8] >= **it** | `0x089770` air_pump_condition_b |
| `0x0C49F0` | air_pump_condition_b_air_pulse_test_no_cut_passes_limit | u16 | 0 | same | [A7E6] >= **it** | `0x089770` air_pump_condition_b |
| `0x0C49F2` | air_pump_condition_b_air_pump_time_1_limit | u16 | 0 | same | [365C] >= **it** | `0x089770` air_pump_condition_b |
| `0x0C49F4` | air_pump_ready_state_1_air_both_shut_test_load_limit | u16 | 31 | same | [A7EC] >= **it** | `0x089830` air_pump_ready_state_1 |
| `0x0C49F6` | air_pump_ready_state_1_air_both_shut_test_no_cut_limit | u16 | 31 | same | [A7EA] >= **it** | `0x089830` air_pump_ready_state_1 |
| `0x0C49F8` | air_pump_test_steps_air_valve_step_wait_passes_limit | u16 | 2 | same | [A7B8] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C49FA` | air_pump_test_steps_air_valve_state_1_passes_limit | u16 | 125 | same | [A7BA] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C49FC` | air_pump_test_steps_air_valve_steps_airflow_limit | u16 | 0 | same | [A7EE] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C49FE` | air_pump_test_steps_air_valve_state_2_passes_limit_low | u16 | 31 | same | [A7BC] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C4A00` | air_pump_test_steps_air_valve_state_2_passes_limit_high | u16 | 125 | same | [A7BC] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C4A02` | air_pump_test_steps_air_valve_state_3_passes_limit_low | u16 | 31 | same | [A7BE] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C4A04` | air_pump_test_steps_air_valve_state_3_passes_limit_high | u16 | 125 | same | [A7BE] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C4A06` | air_pump_test_steps_air_valve_state_4_passes_limit_low | u16 | 31 | same | [A7C0] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C4A08` | air_pump_test_steps_air_valve_state_4_passes_limit_high | u16 | 125 | same | [A7C0] >= **it** | `0x089948` air_pump_test_steps |
| `0x0C4A0A` | air_pulse_valve_1_judge_air_pulse_valve_1_state_limit | u16 | 4 | same | [A7F0] >= **it**<br>[A7F2] >= **it** | `0x089AB6` air_pulse_valve_1_judge<br>`0x089D28` air_pulse_valve_2_judge |
| `0x0C4A0C` | air_pulse_valve_1_judge_air_pulse_valve_1_count_limit | u16 | 208 | same | [A716] >= **it**<br>[A71A] >= **it** | `0x089AB6` air_pulse_valve_1_judge<br>`0x089D28` air_pulse_valve_2_judge |
| `0x0C4A0E` | air_pulse_valve_2_judge_air_pulse_low_airflow_passes_limit | u16 | 16 | same | [A7F4] >= **it** | `0x089D28` air_pulse_valve_2_judge |
| `0x0C4A10` | air_swing_valve_1_judge_air_swing_valve_1_airflow_limit | u16 | 0 | same | [A7F6] >= **it**<br>[A7F8] >= **it** | `0x08A028` air_swing_valve_1_judge<br>`0x08A27C` air_swing_valve_2_judge |
| `0x0C4A12` | air_pulse_both_shut_judge_air_pulse_both_shut_state_limit | u16 | 4 | same | [A7FA] >= **it** | `0x08A8AC` air_pulse_both_shut_judge |
| `0x0C4A14` | air_pulse_both_shut_judge_air_pulse_both_shut_passes_limit | u16 | 208 | same | [A71E] >= **it** | `0x08A8AC` air_pulse_both_shut_judge |
| `0x0C4A16` | air_pressure_step_1_air_step_1_state_passes_limit | u16 | 18 | same | [A7FE] >= **it** | `0x08AA8A` air_pressure_step_1 |
| `0x0C4A18` | air_pressure_step_1_air_step_1_pump_passes_limit | u16 | 44 | same | [A7FC] >= **it** | `0x08AA8A` air_pressure_step_1 |
| `0x0C4A1A` | air_pressure_step_1_air_step_1_readings_limit | u16 | 13 | same | [A720] >= **it** | `0x08AA8A` air_pressure_step_1 |
| `0x0C4A1C` | air_pressure_step_2_air_valve_state_3_passes_limit | u16 | 18 | same | [A7BE] >= **it** | `0x08ABC4` air_pressure_step_2 |
| `0x0C4A1E` | air_pressure_step_2_air_step_2_readings_limit | u16 | 13 | same | [A722] >= **it** | `0x08ABC4` air_pressure_step_2 |
| `0x0C4A20` | air_pressure_step_3_air_valve_state_4_passes_limit | u16 | 18 | same | [A7C0] >= **it** | `0x08AD02` air_pressure_step_3 |
| `0x0C4A22` | air_pressure_step_3_air_step_3_readings_limit | u16 | 13 | same | [A724] >= **it** | `0x08AD02` air_pressure_step_3 |
| `0x0C4A24` | air_pump_service_allowed_run_passes_limit | u16 | 41 | same | [67EC] >= **it** | `0x08B400` air_pump_service_allowed |
| `0x0C4A26` | air_pump_service_requests_air_pump_service_passes_limit | u16 | 938 | same | [A726] > **it** | `0x08B4CC` air_pump_service_requests |
| `0x0C4A28` | air_pump_service_requests_air_service_shut_passes_limit | u16 | 313 | same | [A728] > **it** | `0x08B4CC` air_pump_service_requests |
| `0x0C4A2A` | air_service_test_steps_air_service_step_1_good_limit | u16 | 63 | same | [A806] >= **it** | `0x08B5AA` air_service_test_steps |
| `0x0C4A2C` | air_service_test_steps_air_service_step_1_bad_limit | u16 | 63 | same | [A808] >= **it** | `0x08B5AA` air_service_test_steps |
| `0x0C4A2E` | air_service_test_steps_air_service_step_2_good_limit | u16 | 63 | same | [A80A] >= **it** | `0x08B5AA` air_service_test_steps |
| `0x0C4A30` | air_service_test_steps_air_service_step_2_bad_limit | u16 | 63 | same | [A80C] >= **it** | `0x08B5AA` air_service_test_steps |
| `0x0C4A32` | air_service_test_steps_air_service_step_1_state_limit | u16 | 16 | same | [A800] >= **it**<br>[A802] >= **it** | `0x08B5AA` air_service_test_steps |
| `0x0C4A34` | air_service_test_steps_air_service_steady_passes_limit | u16 | 31 | same | [A804] >= **it** | `0x08B5AA` air_service_test_steps |
| `0x0C4A36` | air_service_test_judge_air_service_shut_good_passes_limit | u16 | 63 | same | [A810] >= **it** | `0x08B8BE` air_service_test_judge |
| `0x0C4A38` | air_service_test_judge_air_service_shut_bad_passes_limit | u16 | 63 | same | [A812] >= **it** | `0x08B8BE` air_service_test_judge |
| `0x0C4A3A` | air_service_test_judge_air_service_step_3_good_limit | u16 | 63 | same | [A814] >= **it** | `0x08B8BE` air_service_test_judge |
| `0x0C4A3C` | air_service_test_judge_air_service_step_3_bad_limit | u16 | 63 | same | [A816] >= **it** | `0x08B8BE` air_service_test_judge |
| `0x0C4A3E` | air_service_test_judge_air_service_shut_state_limit | u16 | 16 | same | [A80E] >= **it** | `0x08B8BE` air_service_test_judge |
| `0x0C4A40` | air_valve_test_allowed_run_passes_limit | u16 | 1125 | same | [67EC] >= **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C4A42` | air_valve_test_allowed_air_pump_and_valves_off_limit | u16 | 281 | same | [9620] >= **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C4A44` | air_valve_test_allowed_airflow_ok_passes_air_valve_limit | u16 | 109 | same | [9622] >= **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C4A46` | air_valve_test_allowed_no_cut_passes_air_valve_limit | u16 | 31 | same | [9624] >= **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C4A48` | air_pressure_moved_200_outside_pressure_look_passes_limit | u16 | 63 | same | [9626] >= **it** | `0x06DBC6` air_pressure_moved_200 |
| `0x0C4A4A` | air_valve_window_judge_pump_line_look_passes_limit | u16 | 63 | same | [9608] >= **it** | `0x06DC40` air_valve_window_judge |
| `0x0C4A4C` | air_pump_p2444_running_pump_stopped_passes_limit_low | u16 | 94 | same | [9628] >= **it** | `0x06DEB2` air_pump_p2444_running |
| `0x0C4A4E` | air_pump_p2444_running_pump_stopped_passes_limit_high | u16 | 250 | same | [9628] >= **it** | `0x06DEB2` air_pump_p2444_running |
| `0x0C4A50` | air_pump_p2444_service_mode_p2444_pressure_high_passes_limit | u16 | 156 | same | [962A] >= **it**<br>[962C] >= **it** | `0x06E0D4` air_pump_p2444_service_mode |
| `0x0C4A52` | air_pump_p2444_service_mode_air_pump_and_valves_off_limit | u16 | 156 | same | [9620] >= **it** | `0x06E0D4` air_pump_p2444_service_mode |
| `0x0C4A74` | p0453_tank_sensor_high_adc_tank_pressure_limit | u16 | 53674 | same | [4032] >= **it** | `0x096244` p0453_tank_sensor_high |
| `0x0C4A76` | p0452_tank_sensor_low_adc_tank_pressure_limit | u16 | 12753 | same | [4032] >= **it** | `0x096386` p0452_tank_sensor_low |
| `0x0C4A78` | p0441_passive_allowed_run_passes_limit | u16 | 0 | same | [67EC] >= **it** | `0x0853FE` p0441_passive_allowed |
| `0x0C4A7A` | p0441_passive_allowed_vapour_valve_open_passes_limit | u16 | 117 | same | [6A22] >= **it** | `0x0853FE` p0441_passive_allowed |
| `0x0C4A7C` | p0441_passive_test_p0441_no_purge_passes_limit | u16 | 31 | same | [A56E] >= **it** | `0x085500` p0441_passive_test |
| `0x0C4A7E` | p0441_passive_test_p0441_purge_passes_limit | u16 | 31 | same | [A570] >= **it** | `0x085500` p0441_passive_test |
| `0x0C4A80` | p0441_passive_test_limit_1 | u16 | 156 | same | ? >= **it** | `0x085500` p0441_passive_test |
| `0x0C4A82` | p0441_passive_test_p0441_no_purge_mean_limit | u16 | 59 | same | [A55C] > **it**<br>[4032] >= ([A55C] - **it**) or 0 | `0x085500` p0441_passive_test |
| `0x0C4A84` | p0441_passive_test_limit_2 | u16 | 94 | same | ? >= **it**<br>? > (781 + **it**) | `0x085500` p0441_passive_test |
| `0x0C4A86` | p0441_passive_test_margin | u16 | 781 | same | ? > (**it** + 94) | `0x085500` p0441_passive_test |
| `0x0C4A88` | p0441_passive_test_limit_3 | u16 | 63 | same | ? >= **it**<br>[A560] = **it** | `0x085500` p0441_passive_test |
| `0x0C4A8A` | p0441_active_allowed_p0441_wait_limit | u16 | 469 | same | [A562] >= **it** | `0x08578C` p0441_active_allowed |
| `0x0C4A8C` | p0441_active_allowed_vapour_valve_open_passes_limit | u16 | 117 | same | [6A22] >= **it** | `0x08578C` p0441_active_allowed |
| `0x0C4A8E` | p0441_active_allowed_seconds_since_start_limit_1 | u16 | 0 | same | [67EE] >= **it** | `0x08578C` p0441_active_allowed |
| `0x0C4A90` | p0441_active_allowed_seconds_since_start_limit_2 | u16 | 0 | same | [67EE] >= **it** | `0x08578C` p0441_active_allowed |
| `0x0C4A92` | p0441_active_test_p0441_active_passes_margin_1 | u16 | 23 | same | [A564] >= (**it** + 23)<br>[A564] >= **it**<br>[A564] >= ((**it** + 23) + 234) | `0x085A10` p0441_active_test |
| `0x0C4A94` | p0441_active_test_p0441_active_passes_margin_2 | u16 | 23 | same | [A564] >= (23 + **it**)<br>[A564] >= ((23 + **it**) + 234) | `0x085A10` p0441_active_test |
| `0x0C4A96` | p0441_active_test_p0441_active_passes_margin_3 | u16 | 234 | same | [A564] >= ((23 + 23) + **it**) | `0x085A10` p0441_active_test |
| `0x0C4A98` | leak_test_allowed_leak_test_time_s_limit | u16 | 1641 | same | [ACC4] >= **it** | `0x09155E` leak_test_allowed |
| `0x0C4A9A` | leak_test_give_up_or_wake_again_leak_give_up_passes_limit | u16 | 78 | same | [ACFA] >= **it**<br>[ACFC] >= **it** | `0x091944` leak_test_give_up_or_wake_again |
| `0x0C4A9C` | leak_test_steps_leak_step_passes_last_limit_1 | u16 | 938 | same | [ACF8] >= **it**<br>[ACC6] >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4A9E` | leak_test_steps_leak_step_passes_limit_1 | u16 | 156 | same | [ACC6] >= **it**<br>[ACF8] >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AA0` | leak_test_steps_leak_step_passes_limit_2 | u16 | 109 | same | [ACC6] >= **it**<br>? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AA2` | leak_test_steps_limit_2 | u16 | 4531 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AA4` | leak_test_steps_limit_3 | u16 | 39 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AA6` | leak_test_steps_leak_step_passes_last_limit_2 | u16 | 297 | same | [ACF8] >= **it**<br>[ACC6] >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AA8` | leak_test_steps_leak_step_passes_last_limit_3 | u16 | 156 | same | [ACF8] >= **it**<br>? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AAA` | leak_test_steps_leak_step_passes_limit_3 | u16 | 156 | same | [ACC6] >= **it**<br>[ACF8] >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AAC` | leak_test_steps_limit_4 | u16 | 188 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AAE` | leak_test_steps_leak_early_vacuum_count_limit | u16 | 8 | same | [ACFE] >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AB0` | leak_test_steps_limit_5 | u16 | 469 | same | ? >= **it**<br>[34B0] = word(**it**) | `0x091AA4` leak_test_steps |
| `0x0C4AB2` | leak_test_steps_limit_6 | u16 | 14063 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AB4` | leak_test_steps_leak_step_passes_last_limit_4 | u16 | 14047 | same | [ACF8] >= **it**<br>? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AB6` | leak_test_steps_limit_7 | u16 | 156 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AB8` | leak_test_steps_limit_8 | u16 | 1 | same | ? > **it** | `0x091AA4` leak_test_steps |
| `0x0C4ABA` | leak_test_steps_limit_9 | u16 | 109 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4ABC` | leak_test_steps_limit_10 | u16 | 39 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4ABE` | leak_test_steps_leak_step_passes_last_limit_5 | u16 | 297 | same | [ACF8] >= **it**<br>? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AC0` | leak_test_steps_leak_step_passes_last_limit_6 | u16 | 156 | same | [ACF8] >= **it**<br>? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AC2` | leak_test_steps_limit_11 | u16 | 156 | same | ? >= **it**<br>[ACF8] >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AC4` | leak_test_steps_limit_12 | u16 | 250 | same | ? >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AC6` | leak_test_steps_limit_13 | u16 | 406 | same | ? >= **it**<br>[ACF8] >= **it** | `0x091AA4` leak_test_steps |
| `0x0C4AC8` | leak_test_report_run_passes_limit | u16 | 1250 | same | [67EC] >= **it** | `0x092F1A` leak_test_report |
| `0x0C4ACA` | leak_test_new_drive_run_passes_limit | u16 | 1875 | same | [67EC] >= **it** | `0x0944B4` leak_test_new_drive |
| `0x0C4ACC` | scan_leak_test_allowed_seconds_since_start_limit | u16 | 5 | same | [67EE] >= **it** | `0x094542` scan_leak_test_allowed |
| `0x0C4ACE` | scan_leak_test_allowed_scan_leak_drive_passes_limit | u16 | 8 | same | [AD00] >= **it** | `0x094542` scan_leak_test_allowed |
| `0x0C4AD0` | scan_leak_test_zero_leak_test_step_passes_limit | u16 | 78 | same | [ACCE] >= **it** | `0x09480A` scan_leak_test_zero |
| `0x0C4AD2` | scan_leak_test_reference_leak_test_step_passes_limit_low | u16 | 78 | same | [ACCE] >= **it** | `0x094914` scan_leak_test_reference |
| `0x0C4AD4` | scan_leak_test_reference_leak_test_step_passes_limit_high | u16 | 156 | same | [ACCE] >= **it** | `0x094914` scan_leak_test_reference |
| `0x0C4AD6` | scan_leak_test_valve_leak_test_step_passes_limit | u16 | 47 | same | [ACCE] >= **it** | `0x0949EC` scan_leak_test_valve |
| `0x0C4AD8` | scan_leak_test_pull_leak_test_step_passes_limit | u16 | 94 | same | [ACCE] >= **it** | `0x094A80` scan_leak_test_pull |
| `0x0C4ADA` | scan_leak_test_purge_leak_test_step_passes_limit | u16 | 156 | same | [ACCE] >= **it** | `0x094AC4` scan_leak_test_purge |
| `0x0C4ADC` | scan_leak_test_wait_leak_test_step_passes_limit | u16 | 1 | same | [ACCE] >= **it** | `0x094BDC` scan_leak_test_wait |
| `0x0C4ADE` | scan_leak_test_large_leak_test_step_passes_limit | u16 | 1 | same | [ACCE] >= **it** | `0x094BFC` scan_leak_test_large_check |
| `0x0C4AE0` | p2419_bad_passes_line_limit | u16 | 20 | same | [AD16] >= **it** | `0x095AA4` p2419_check |
| `0x0C4AE2` | p2419_good_passes_line_limit | u16 | 20 | same | [AD14] >= **it** | `0x095AA4` p2419_check |
| `0x0C4AE4` | p2420_bad_passes_line_limit | u16 | 20 | same | [AD1A] >= **it** | `0x095C10` p2420_check |
| `0x0C4AE6` | p2420_good_passes_line_limit | u16 | 20 | same | [AD18] >= **it** | `0x095C10` p2420_check |
| `0x0C4AE8` | p2401_bad_passes_line_limit | u16 | 20 | same | [AD1E] >= **it** | `0x095E6C` p2401_check |
| `0x0C4AEA` | p2401_good_passes_line_limit | u16 | 20 | same | [AD1C] >= **it** | `0x095E6C` p2401_check |
| `0x0C4AEC` | p2402_bad_passes_line_limit | u16 | 20 | same | [AD22] >= **it** | `0x095FD0` p2402_check |
| `0x0C4AEE` | p2402_good_passes_line_limit | u16 | 20 | same | [AD20] >= **it** | `0x095FD0` p2402_check |
| `0x0C4AF0` | p0452_tank_sensor_low_p0452_bad_passes_line_limit | u16 | 16 | same | [AD26] >= **it** | `0x096386` p0452_tank_sensor_low |
| `0x0C4AF2` | p0453_tank_sensor_high_p0453_good_passes_line_limit | u16 | 16 | same | [AD28] >= **it**<br>[AD24] >= **it** | `0x096244` p0453_tank_sensor_high<br>`0x096386` p0452_tank_sensor_low |
| `0x0C4AF4` | p0453_tank_sensor_high_p0453_bad_passes_line_limit | u16 | 16 | same | [AD2A] >= **it** | `0x096244` p0453_tank_sensor_high |
| `0x0C4AF6` | p0451_allowed_key_on_passes_task9_limit_low | u16 | 63 | same | [69EC] >= **it** | `0x06F8C4` p0451_allowed |
| `0x0C4AF8` | p0451_allowed_key_on_passes_task9_limit_high | u16 | 7500 | same | [69EC] >= **it** | `0x06F8C4` p0451_allowed |
| `0x0C4AFA` | dtc_P0451_compare_p0451_far_passes_limit | u16 | 10 | same | [96FC] >= **it**<br>[96FE] >= **it** | `0x06FA10` dtc_P0451_compare |
| `0x0C4AFC` | tank_pressure_steady_gate_run_passes_limit | u16 | 2500 | same | [67EC] >= **it** | `0x06F5C2` tank_pressure_steady_gate |
| `0x0C4AFE` | tank_pressure_steady_gate_tank_valves_since_worked_limit | u16 | 156 | same | [96EC] >= **it** | `0x06F5C2` tank_pressure_steady_gate |
| `0x0C4B00` | tank_pressure_steady_gate_tank_pressure_since_jump_margin | u16 | 203 | same | [96E8] >= (**it** + 80) | `0x06F5C2` tank_pressure_steady_gate |
| `0x0C4B08` | starter_relay_low_test_speed_limit | f32 | 1 | same | **it** > [65FC] | `0x08CE14` starter_relay_low_test |
| `0x0C4B0C` | throttle_duty_servo_duty_percent_limit | f32 | 95 | same | **it** > \|[8D4C] - 0\| | `0x07FB7A` throttle_duty_check |
| `0x0C4B10` | throttle_duty_rpm_limit | f32 | 500 | same | **it** > [6624] | `0x07FB7A` throttle_duty_check |
| `0x0C4B14` | throttle_supply_low_allowed_battery_voltage_lag_limit | f32 | 11 | same | **it** > [63B0]<br>(**it** - 5) > [63B0] | `0x07FD6A` throttle_supply_low_allowed |
| `0x0C4B18` | throttle_supply_low_allowed_battery_voltage_lag_margin | f32 | 5 | same | (11 - **it**) > [63B0] | `0x07FD6A` throttle_supply_low_allowed |
| `0x0C4B1C` | throttle_supply_low_throttle_motor_supply_volts_limit | f32 | 5 | same | [6598] > **it** | `0x07FDBE` throttle_supply_low_check |
| `0x0C4B20` | throttle_supply_stuck_allowed_battery_voltage_lag_limit | f32 | 6 | same | **it** > [63B0] | `0x07FE28` throttle_supply_stuck_allowed |
| `0x0C4B24` | throttle_supply_stuck_throttle_motor_supply_volts_limit | f32 | 5 | same | **it** > [6598] | `0x07FE5C` throttle_supply_stuck_check |
| `0x0C4B28` | throttle_return_spring_test_start_motor_position_target_limit | f32 | 2 | same | **it** > \|[8CE0] - [6228]\| | `0x087F7A` throttle_return_spring_test_start |
| `0x0C4B2C` | throttle_return_spring_test_result_return_spring_start_position_limit | f32 | 2 | same | **it** > ([A5D8] - [6228]) | `0x08804A` throttle_return_spring_test_result |
| `0x0C4B30` | throttle_open_spring_test_start_motor_position_target_limit | f32 | 2 | same | **it** > \|[8CE0] - [6228]\| | `0x082882` throttle_open_spring_test_start |
| `0x0C4B34` | throttle_open_spring_test_result_throttle_pos_main_unit_limit | f32 | 0 | same | **it** > ([6228] - [A444]) | `0x082974` throttle_open_spring_test_result |
| `0x0C4B38` | throttle_stop_throttle_stop_keyon_limit_low | f32 | 9.884 | same | **it** > [210C]<br>**it** > [211C] | `0x07F71A` throttle_stop_check |
| `0x0C4B3C` | throttle_stop_throttle_stop_keyon_limit_high | f32 | 20.116 | same | [210C] > **it**<br>[211C] > **it** | `0x07F71A` throttle_stop_check |
| `0x0C4B40` | throttle_sensor_disagree_P2135_plate_1_opening_limit_1 | f32 | 2.125 | same | **it** > [AB64] | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B44` | throttle_sensor_disagree_P2135_plate_1_opening_limit_2 | f32 | 4.25 | same | **it** > [AB64] | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B48` | throttle_sensor_disagree_P2135_plate_1_opening_limit_3 | f32 | 9 | same | **it** > [AB64] | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B4C` | throttle_sensor_disagree_P2135_plate_1_opening_limit_4 | f32 | 31.625 | same | **it** > [AB64] | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B50` | throttle_sensor_disagree_P2135_p2135_limit_step_up | f32 | 125 | same | [AB6C] = (5.15 + **it**) or 5.15 | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B54` | throttle_sensor_disagree_P2135_p2135_limit_value | f32 | 5.15 | same | [AB6C] = (**it** + 125) or **it** | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B58` | throttle_sensor_disagree_P2135_number_1 | f32 | 6.15 | same | (5.15 or **it** or 8.28 or 10.4 + 125) | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B5C` | throttle_sensor_disagree_P2135_number_2 | f32 | 8.28 | same | (5.15 or 6.15 or **it** or 10.4 + 125) | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B60` | throttle_sensor_disagree_P2135_number_3 | f32 | 10.4 | same | (5.15 or 6.15 or 8.28 or **it** + 125) | `0x08F0E2` throttle_sensor_disagree_P2135 |
| `0x0C4B68` | pedal_compare_counters_pedal_2_opening_over_rest_limit_1 | f32 | 0.6 | same | **it** > [957C] | `0x06C4A2` pedal_compare_counters |
| `0x0C4B6C` | pedal_compare_counters_pedal_2_opening_over_rest_limit_2 | f32 | 1.2 | same | **it** > [957C] | `0x06C4A2` pedal_compare_counters |
| `0x0C4B70` | pedal_compare_counters_pedal_2_opening_over_rest_limit_3 | f32 | 2 | same | **it** > [957C] | `0x06C4A2` pedal_compare_counters |
| `0x0C4B74` | pedal_compare_counters_pedal_2_opening_over_rest_limit_4 | f32 | 4 | same | **it** > [957C] | `0x06C4A2` pedal_compare_counters |
| `0x0C4B78` | pedal_compare_counters_pedal_sensors_may_differ_value_1 | f32 | 1.465 | same | [9588] = **it** or 1.597 or 1.663 or 2.455 | `0x06C4A2` pedal_compare_counters |
| `0x0C4B7C` | pedal_compare_counters_pedal_sensors_may_differ_value_2 | f32 | 1.597 | same | [9588] = 1.465 or **it** or 1.663 or 2.455 | `0x06C4A2` pedal_compare_counters |
| `0x0C4B80` | pedal_compare_counters_pedal_sensors_may_differ_value_3 | f32 | 1.663 | same | [9588] = 1.465 or 1.597 or **it** or 2.455 | `0x06C4A2` pedal_compare_counters |
| `0x0C4B84` | pedal_compare_counters_pedal_sensors_may_differ_value_4 | f32 | 2.455 | same | [9588] = 1.465 or 1.597 or 1.663 or **it** | `0x06C4A2` pedal_compare_counters |
| `0x0C4B8C` | pedal_compare_counters_pedal_travel_after_zero_limit | f32 | 6.815 | same | **it** > \|[64A0] - [64A4]\| | `0x06C4A2` pedal_compare_counters |
| `0x0C4B90` | self_test_pedal_raw_test_pedal_copy_limit | f32 | 1.19 | same | **it** > \|[A32C] - [A328]\| | `0x07E664` self_test_pedal_raw |
| `0x0C4B94` | self_test_pedal_percent_argument | f32 | 200 | same | argument f6 of 0x07EE2C: **it** | `0x07E6D2` self_test_pedal_percent |
| `0x0C4BD0` | self_test_pedal_final_argument | f32 | 52.999 | same | argument f6 of 0x07EE2C: **it** | `0x07E714` self_test_pedal_final |
| `0x0C4BE4` | self_test_speed_factor_argument | f32 | 0.8 | same | argument f6 of 0x07EE2C: **it** | `0x07E7D0` self_test_speed_factor |
| `0x0C4C00` | self_test_cruise_and_cap_argument | f32 | 100 | same | argument f6 of 0x07EE2C: **it** | `0x07E82A` self_test_cruise_and_cap |
| `0x0C4C14` | self_test_request_follower_argument | f32 | 150 | same | argument f6 of 0x07EE2C: **it** | `0x07E864` self_test_request_follower |
| `0x0C4C38` | self_test_pedal_request_argument | f32 | 592.969 | same | argument f7 of 0x07EE7E: **it** | `0x07E890` self_test_pedal_request |
| `0x0C4C3C` | self_test_pedal_argument | f32 | 92.9688 | same | argument f7 of 0x07EE7E: **it** | `0x07E8C0` self_test_pedal_step |
| `0x0C4C8C` | self_test_plate_map_argument | f32 | 4 | same | argument f6 of 0x07EE2C: **it** | `0x07E8F2` self_test_plate_map |
| `0x0C4CA8` | self_test_start_plate_argument | f32 | 0 | same | argument f6 of 0x07EE2C: **it** | `0x07E91E` self_test_start_plate |
| `0x0C4CB4` | self_test_idle_plate_argument | f32 | 40 | same | argument f6 of 0x07EE2C: **it** | `0x07E94A` self_test_idle_plate |
| `0x0C4CB8` | self_test_plate_target_argument | f32 | 156 | same | argument f7 of 0x07EE7E: **it** | `0x07E976` self_test_plate_target |
| `0x0C4CF8` | self_test_motor_target_rpm_limit | f32 | 500 | same | **it** > [6624] | `0x07E9B4` self_test_motor_target |
| `0x0C4CFC` | self_test_motor_target_argument | f32 | 113.91 | same | argument f6 of 0x07EE2C: **it** | `0x07E9B4` self_test_motor_target |
| `0x0C4D18` | self_test_rise_argument | f32 | 150 | same | argument f6 of 0x07EE2C: **it** | `0x07EADC` self_test_rise_ramp |
| `0x0C4D4C` | self_test_request_fall_argument | f32 | 400 | same | argument f7 of 0x07EE7E: **it** | `0x07EB08` self_test_request_fall |
| `0x0C4D74` | self_test_request_cap_argument | f32 | 450 | same | argument f6 of 0x07EE2C: **it** | `0x07EB38` self_test_request_cap |
| `0x0C4D80` | self_test_external_cap_argument | f32 | 200 | same | argument f6 of 0x07EE2C: **it** | `0x07EB7A` self_test_external_cap |
| `0x0C4D94` | self_test_rpm_cap_argument | f32 | 400 | same | argument f6 of 0x07EE2C: **it** | `0x07EBA6` self_test_rpm_cap |
| `0x0C4DA8` | self_test_request_as_pedal_argument | f32 | 109.999 | same | argument f7 of 0x07EE7E: **it** | `0x07EBD2` self_test_request_as_pedal |
| `0x0C4DC8` | self_test_torque_ceiling_sum_argument | f32 | 600 | same | argument f6 of 0x07EE2C: **it** | `0x07EC42` self_test_torque_ceiling_sum |
| `0x0C4DD4` | self_test_plate_above_stop_argument | f32 | 9 | same | argument f6 of 0x07EE2C: **it** | `0x07ECD0` self_test_plate_above_stop |
| `0x0C4DD8` | self_test_table_cap_argument | f32 | 500 | same | argument f6 of 0x07EE2C: **it** | `0x07EE00` self_test_table_cap |
| `0x0C4DF8` | can_bus_fault_watch_battery_limit | f32 | 10.9 | same | [4130] > **it** | `0x06D222` network_codes_allowed |
| `0x0C4DFC` | p0068_allowed_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x085D9A` p0068_allowed |
| `0x0C4E00` | p0068_low_count_rpm_limit | f32 | 2500 | same | **it** > [6624] | `0x085DE8` p0068_low_count |
| `0x0C4E04` | p0068_low_count_throttle_plate_angle_limit | f32 | 10 | same | **it** > [62DC] | `0x085DE8` p0068_low_count |
| `0x0C4E08` | p0068_low_count_load_limit | f32 | 1.356 | same | [63F8] > **it** | `0x085DE8` p0068_low_count |
| `0x0C4E0C` | p0068_high_count_rpm_limit_low | f32 | 600 | same | **it** > [6624] | `0x085E5C` p0068_high_count |
| `0x0C4E10` | p0068_high_count_rpm_limit_high | f32 | 900 | same | **it** > [6624] | `0x085E5C` p0068_high_count |
| `0x0C4E14` | p0068_high_count_throttle_plate_angle_limit | f32 | 2.75 | same | **it** > [62DC] | `0x085E5C` p0068_high_count |
| `0x0C4E18` | p0068_high_count_load_limit | f32 | 0.4 | same | **it** > [63F8] | `0x085E5C` p0068_high_count |
| `0x0C4E1C` | p0111_allowed_start_coolant_limit | f32 | 200 | same | **it** > [6354]<br>**it** > [6358] | `0x08D5EE` p0111_allowed<br>`0x0A8D30` readiness_this_drive_b |
| `0x0C4E20` | p0111_allowed_speed_limit_1 | f32 | 200 | same | **it** or 200 > [65FC] | `0x08D5EE` p0111_allowed |
| `0x0C4E24` | p0111_allowed_speed_limit_2 | f32 | 200 | same | 200 or **it** > [65FC] | `0x08D5EE` p0111_allowed |
| `0x0C4E28` | p0111_allowed_coolant_at_engine_stop_limit_1 | f32 | 0 | same | **it** or 0 > \|[2184] - [6354]\| | `0x08D5EE` p0111_allowed |
| `0x0C4E2C` | p0111_allowed_coolant_at_engine_stop_limit_2 | f32 | 0 | same | 0 or **it** > \|[2184] - [6354]\| | `0x08D5EE` p0111_allowed |
| `0x0C4E30` | p0111_warm_gate_coolant_limit_low | f32 | 70 | same | **it** or 95 > [6350] | `0x08D43A` p0111_warm_gate |
| `0x0C4E34` | p0111_warm_gate_coolant_limit_high | f32 | 95 | same | 70 or **it** > [6350] | `0x08D43A` p0111_warm_gate |
| `0x0C4E38` | p0111_warm_gate_p0111_air_wanted_value | f32 | 0 | same | [A86C] = **it** | `0x08D43A` p0111_warm_gate |
| `0x0C4E3C` | p0111_drive_gate_airflow_limit | f32 | 15 | same | **it** > [63C4] | `0x08D498` p0111_drive_gate |
| `0x0C4E40` | p0111_drive_gate_speed_limit_low | f32 | 4 | same | **it** > [65FC] | `0x08D498` p0111_drive_gate |
| `0x0C4E44` | p0111_drive_gate_speed_limit_high | f32 | 40 | same | **it** > [65FC] | `0x08D498` p0111_drive_gate |
| `0x0C4E48` | p0111_report_p0111_intake_air_lowest_margin | f32 | 0.02 | same | ([A85C] + **it**) > [A858] | `0x08D6BE` p0111_report |
| `0x0C4E4C` | p0125_time_limit_p0125_ms_allowed_floor_high | f32 | 451056 | same | [ABB8] = max((**it** + -25870 * [ABB0]), 192356)<br>returns max((**it** + -25870 * [ABB0]), 192356) | `0x08FA54` p0125_time_limit |
| `0x0C4E50` | p0125_time_limit_p0125_ms_allowed_factor | f32 | 25870 | same | [ABB8] = max((451056 + -**it** * [ABB0]), 192356)<br>returns max((451056 + -**it** * [ABB0]), 192356) | `0x08FA54` p0125_time_limit |
| `0x0C4E54` | p0125_time_limit_p0125_ms_allowed_floor_low | f32 | 192356 | same | [ABB8] = max((451056 + -25870 * [ABB0]), **it**)<br>returns max((451056 + -25870 * [ABB0]), **it**) | `0x08FA54` p0125_time_limit |
| `0x0C4E58` | p0125_report_coolant_temp_from_adc_limit | f32 | 20 | same | **it** > [4144] | `0x08FB58` p0125_report |
| `0x0C4E5C` | p0125_allowed_coolant_at_start_request_limit | f32 | 20 | same | **it** > [635C] | `0x08FAEC` p0125_allowed |
| `0x0C4E60` | p0116_allowed_engine_off_seconds_keyon_limit | f32 | 21600 | same | **it** > [8EAC] | `0x08FEB6` p0116_allowed |
| `0x0C4E64` | p0116_judge_p0116_coolant_mean_limit | f32 | 45 | same | [ABCC] > **it** | `0x08FF28` p0116_judge |
| `0x0C4E68` | p0461_fuel_check_air_limit_high | f32 | 165375 | same | **it** > [2530] | `0x07132C` p0461_check |
| `0x0C4E6C` | p0461_fuel_level_highest_limit_high | f32 | 2.6 | same | **it** > ([2528] - [2520]) | `0x07132C` p0461_check |
| `0x0C4E70` | p0461_rpm_limit_1 | f32 | 10000 | same | **it** > [6624] | `0x07132C` p0461_check |
| `0x0C4E74` | p0461_ratio_counts_fuel_check_air_limit | f32 | 165375 | same | **it** > [2530] | `0x071564` p0461_ratio_counts |
| `0x0C4E78` | p0461_fuel_check_air_limit_low | f32 | 1670 | same | **it** > [2530] | `0x07132C` p0461_check |
| `0x0C4E7C` | p0461_fuel_level_highest_limit_low | f32 | 0.068 | same | **it** > ([2528] - [2520]) | `0x07132C` p0461_check |
| `0x0C4E80` | p0461_rpm_limit_2 | f32 | 10000 | same | **it** > [6624] | `0x07132C` p0461_check |
| `0x0C4E84` | p0461_fuel_check_metres_limit | f32 | 2070 | same | **it** > [9788] | `0x07132C` p0461_check |
| `0x0C4E88` | cat_monitor_coolant_limit | f32 | 68.5 | same | **it** > [6350] | `0x073A74` cat_monitor_permit |
| `0x0C4E8C` | cat_monitor_exhaust_temp_estimate_limit | f32 | 450 | same | **it** > [A484]<br>(**it** - 50) > [A484] | `0x073A74` cat_monitor_permit |
| `0x0C4E90` | cat_monitor_exhaust_temp_estimate_margin | f32 | 50 | same | (450 - **it**) > [A484] | `0x073A74` cat_monitor_permit |
| `0x0C4E94` | catalyst_test_measuring_flag_front_lambda_for_catalyst_limit | f32 | 0.1 | same | **it** > \|[98B8] - [98B0]\| | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4E98` | catalyst_test_normal_speed_limit_1 | f32 | 60 | same | **it** > [65FC] | `0x0734E6` catalyst_test_normal |
| `0x0C4E9C` | catalyst_test_normal_speed_limit_2 | f32 | 60 | same | **it** > [65FC] | `0x0734E6` catalyst_test_normal |
| `0x0C4EA0` | catalyst_test_measuring_flag_airflow_plain_copy_limit_low | f32 | 10 | same | **it** > [63D8] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EA4` | catalyst_test_measuring_flag_airflow_plain_copy_limit_high | f32 | 50 | same | **it** > [63D8] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EA8` | catalyst_test_measuring_flag_load_cell_delta_limit | f32 | 0.02 | same | **it** > \|[63FC] - 0\| | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EAC` | catalyst_test_measuring_flag_target_part_for_catalyst_limit_low | f32 | -0.015 | same | **it** > [98C4] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EB0` | catalyst_test_measuring_flag_target_part_for_catalyst_limit_high | f32 | -0.00475 | same | **it** > [98C4] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EB4` | catalyst_test_measuring_flag_afc_for_catalyst_limit_low | f32 | 0.85 | same | **it** > [98C8] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EB8` | catalyst_test_measuring_flag_afc_for_catalyst_limit_high | f32 | 1.15 | same | **it** > [98C8] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EBC` | catalyst_test_measuring_flag_limit_4 | f32 | -0.0456 | same | **it** > [9838] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EC0` | catalyst_test_measuring_flag_limit_5 | f32 | 0.0456 | same | **it** > [9838] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EC4` | catalyst_test_measuring_flag_purge_part_for_catalyst_limit_low | f32 | 0.195 | same | **it** > [98C0] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4EC8` | catalyst_test_measuring_flag_purge_part_for_catalyst_limit_high | f32 | 0.2 | same | **it** > [98C0] | `0x073BF0` catalyst_test_measuring_flag |
| `0x0C4ECC` | catalyst_test_normal_catalyst_front_swing_min_value | f32 | 0.325 | same | [9888] = **it** | `0x0734E6` catalyst_test_normal |
| `0x0C4ED0` | catalyst_test_service_catalyst_front_swing_min_value | f32 | 0.001 | same | [9888] = **it** | `0x0737F4` catalyst_test_service |
| `0x0C4ED4` | catalyst_test_normal_catalyst_front_swing_needed_value | f32 | 0.879 | same | [988C] = **it** | `0x0734E6` catalyst_test_normal |
| `0x0C4ED8` | catalyst_test_service_catalyst_front_swing_needed_value | f32 | 0.35 | same | [988C] = **it** | `0x0737F4` catalyst_test_service |
| `0x0C4EDC` | catalyst_swing_ratio_catalyst_mean_airflow_limit_low | f32 | 15 | same | **it** > [9834] | `0x074208` catalyst_swing_ratio |
| `0x0C4EE0` | catalyst_swing_ratio_catalyst_mean_airflow_limit_high | f32 | 45 | same | **it** > [9834] | `0x074208` catalyst_swing_ratio |
| `0x0C4EE4` | catalyst_test_normal_catalyst_number_factor | f32 | 0.0044 | same | [9828] = ([9824] + (((**it** * ([9846] * 32 + 0)) * [9824]) / table 0AB4C0)) | `0x0734E6` catalyst_test_normal |
| `0x0C4EE8` | catalyst_test_normal_p0420_number_smoothing | f32 | 1 | same | [2574] = smooth([9828], [2574], **it**) | `0x0734E6` catalyst_test_normal |
| `0x0C4EEC` | catalyst_rear_fall_time_cut_start_temp_estimate_limit | f32 | 450 | same | **it** > [A3DC] | `0x0742C4` catalyst_rear_fall_time |
| `0x0C4EF0` | catalyst_rear_fall_time_cut_start_rpm_limit | f32 | 1600 | same | **it** > [A3D8] | `0x0742C4` catalyst_rear_fall_time |
| `0x0C4EF4` | catalyst_test_normal_p0420_limit_value | f32 | 7.94 | same | [9850] = **it** | `0x0734E6` catalyst_test_normal |
| `0x0C4EF8` | catalyst_test_service_p0420_limit_value | f32 | 7.94 | same | [9850] = **it** | `0x0737F4` catalyst_test_service |
| `0x0C4EFC` | cat_monitor_permit_short_mode_catalyst_heat_est_limit | f32 | 0 | same | **it** > [6B30] | `0x074568` cat_monitor_permit_short_mode |
| `0x0C4F00` | cat_monitor_permit_short_mode_speed_limit_low | f32 | 72 | same | **it** > [65FC] | `0x074568` cat_monitor_permit_short_mode |
| `0x0C4F04` | cat_monitor_permit_short_mode_speed_limit_high | f32 | 104 | same | **it** > [65FC] | `0x074568` cat_monitor_permit_short_mode |
| `0x0C4F08` | catalyst_measuring_front_o2_lambda_lag_limit | f32 | 0.1 | same | **it** > \|[6540] - [77C8]\| | `0x0745FE` catalyst_measuring_step |
| `0x0C4F0C` | catalyst_measuring_load_cell_delta_limit | f32 | 0.02 | same | **it** > \|[63FC] - 0\| | `0x0745FE` catalyst_measuring_step |
| `0x0C4F54` | misfire_retard_shift_misfire_limit_retard_shift_value_1 | f32 | 0 | same | [9A4C] = **it** | `0x077ADE` misfire_retard_shift |
| `0x0C4F58` | misfire_retard_shift_misfire_limit_retard_shift_value_2 | f32 | 0 | same | [9A4C] = **it** | `0x077ADE` misfire_retard_shift |
| `0x0C4F5C` | misfire_counting_allowed_misfire_rpm_limit_low | f32 | 600 | same | [A198] > **it** | `0x0778E4` misfire_counting_allowed |
| `0x0C4F60` | misfire_counting_allowed_misfire_rpm_limit_high | f32 | 2500 | same | **it** > [A198] | `0x0778E4` misfire_counting_allowed |
| `0x0C4F64` | misfire_counting_allowed_load_limit_low | f32 | 0.2 | same | [63F8] > **it** | `0x0778E4` misfire_counting_allowed |
| `0x0C4F68` | misfire_counting_allowed_load_limit_high | f32 | 0.8 | same | **it** > [63F8] | `0x0778E4` misfire_counting_allowed |
| `0x0C4F6C` | misfire_retard_shift_gearbox_timing_retard_limit | f32 | -200 | same | [803C] > **it** | `0x077ADE` misfire_retard_shift |
| `0x0C4F70` | misfire_retard_shift_misfire_limit_retard_shift_value_3 | f32 | 0 | same | [9A4C] = **it** | `0x077ADE` misfire_retard_shift |
| `0x0C4F74` | misfire_retard_shift_tip_in_timing_pull_limit | f32 | -200 | same | [805C] > **it** | `0x077ADE` misfire_retard_shift |
| `0x0C4F78` | misfire_retard_shift_timing_term_one_call_zero_limit | f32 | -200 | same | [80C4] > **it** | `0x077ADE` misfire_retard_shift |
| `0x0C4F7C` | misfire_retard_shift_clutch_lift_retard_deg_limit | f32 | -200 | same | **it** > [7EC8] | `0x077ADE` misfire_retard_shift |
| `0x0C4F80` | misfire_mon_400_report_record40_misfire_200_shares_limit | f32 | 0.9 | same | [9F80] > **it**<br>[9F84] > **it**<br>[9F88] > **it** | `0x079D00` misfire_mon_400_report_record40 |
| `0x0C4F84` | misfire_signal_misfire_rpm_limit_1 | f32 | 8000 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C4F90` | misfire_signal_misfire_speed_drop_2_to_3_limit_high | f32 | 21.15 | same | 15.52 or **it** > [9944] | `0x0764EE` misfire_signal_writer |
| `0x0C4F94` | misfire_signal_misfire_speed_drop_2_to_3_limit_low | f32 | 15.52 | same | **it** or 21.15 > [9944] | `0x0764EE` misfire_signal_writer |
| `0x0C4F98` | misfire_signal_misfire_speed_drop_4_to_5_limit_high | f32 | 16.92 | same | 14.42 or **it** > [9948] | `0x0764EE` misfire_signal_writer |
| `0x0C4F9C` | misfire_signal_misfire_speed_drop_4_to_5_limit_low | f32 | 14.42 | same | **it** or 16.92 > [9948] | `0x0764EE` misfire_signal_writer |
| `0x0C4FA0` | misfire_mon_selector_B0_misfire_pressure_least_margin | f32 | 100 | same | ([9A54] + **it**) > [61FC] | `0x077336` misfire_mon_selector_B0_writer |
| `0x0C4FA4` | misfire_throttle_jump_note_throttle_opening_change_limit_1 | f32 | 14 | same | **it** > \|[62F0] - 0\| | `0x07757C` misfire_throttle_jump_note |
| `0x0C4FA8` | misfire_throttle_jump_note_throttle_opening_change_limit_2 | f32 | 14 | same | **it** > \|[62F0] - 0\| | `0x07757C` misfire_throttle_jump_note |
| `0x0C4FAC` | misfire_least_pressure_speed_limit_low | f32 | 254 | same | **it** > [65FC] | `0x07760E` misfire_least_pressure |
| `0x0C4FB0` | misfire_least_pressure_speed_limit_high | f32 | 255 | same | **it** > [65FC] | `0x07760E` misfire_least_pressure |
| `0x0C4FB4` | misfire_conditions_misfire_rpm_change_limit | f32 | 1000 | same | **it** > [9A50] | `0x077774` misfire_conditions |
| `0x0C4FB8` | misfire_conditions_misfire_rpm_limit_low | f32 | 550 | same | **it** > [A198] | `0x077774` misfire_conditions |
| `0x0C4FBC` | misfire_conditions_misfire_rpm_limit_high | f32 | 6700 | same | **it** > [A198] | `0x077774` misfire_conditions |
| `0x0C4FC0` | misfire_counting_allowed_battery_limit | f32 | 8 | same | **it** > [4130] | `0x0778E4` misfire_counting_allowed |
| `0x0C4FC4` | misfire_retard_shift_cold_start_retard_limit | f32 | 100 | same | **it** > [7FBC] | `0x077ADE` misfire_retard_shift |
| `0x0C4FC8` | misfire_retard_shift_speed_limit | f32 | 255 | same | **it** > [65FC] | `0x077ADE` misfire_retard_shift |
| `0x0C4FCC` | misfire_retard_shift_limit | f32 | 100 | same | **it** > ? | `0x077ADE` misfire_retard_shift |
| `0x0C4FD0` | misfire_mon_thresholds_load_misfire_limit_retard_shift_factor | f32 | 1 | same | a cell = limit((((((? + [9A4C]) * [9A38]) * **it**) * [9A44]) * [9A48]), -4000 to 4000)<br>a cell = limit((((((? - [9A4C]) * [9A38]) * **it**) * [9A44]) * [9A48]), -4000 to 4000)<br>a cell = limit((((((? + [9A4C]) * [9A3C]) * **it**) * [9A44]) * [9A48]), 0 to 8000) | `0x077BC4` misfire_mon_thresholds_load |
| `0x0C4FD4` | misfire_rough_pass_count_misfire_rpm_limit_1 | f32 | 3500 | same | **it** or 3500 > [A198] | `0x0782B4` misfire_rough_pass_count |
| `0x0C4FD8` | misfire_rough_pass_count_misfire_rpm_limit_2 | f32 | 3500 | same | 3500 or **it** > [A198] | `0x0782B4` misfire_rough_pass_count |
| `0x0C4FDC` | misfire_severe_flag_manifold_pressure_limit | f32 | 1000 | same | **it** > [620C] | `0x078396` misfire_severe_flag |
| `0x0C4FE0` | misfire_severe_flag_misfire_rpm_limit | f32 | 3600 | same | **it** > [A198] | `0x078396` misfire_severe_flag |
| `0x0C4FE4` | misfire_candidate_A_misfire_A_limit_1_value_low | f32 | 2800 | same | [A1AC] = **it** | `0x078446` misfire_candidate_A |
| `0x0C4FE8` | misfire_candidate_A_misfire_A_limit_1_value_high | f32 | 6700 | same | [A1AC] = **it** | `0x078446` misfire_candidate_A |
| `0x0C4FEC` | misfire_candidate_A_misfire_b_rpm_limit_value_high | f32 | 2000 | same | [A1B0] = **it**<br>[A1B0] = 800 or **it** | `0x078446` misfire_candidate_A<br>`0x078AC2` misfire_confirm_B |
| `0x0C4FF0` | misfire_candidate_A_misfire_b_rpm_limit_value_low | f32 | 800 | same | [A1B0] = **it**<br>[A1B0] = **it** or 2000 | `0x078446` misfire_candidate_A<br>`0x078AC2` misfire_confirm_B |
| `0x0C4FF4` | misfire_conditions_fuel_level_avg_limit | f32 | 9.6 | same | **it** > [637C] | `0x077774` misfire_conditions |
| `0x0C4FF8` | misfire_learn_cell_pick_load_limit_1 | f32 | 0.6 | same | **it** > [63F8] | `0x07A210` misfire_learn_cell_pick |
| `0x0C4FFC` | misfire_learn_cell_pick_load_limit_2 | f32 | 1 | same | **it** > [63F8] | `0x07A210` misfire_learn_cell_pick |
| `0x0C5000` | misfire_learn_cell_pick_load_limit_3 | f32 | 1.4 | same | **it** > [63F8] | `0x07A210` misfire_learn_cell_pick |
| `0x0C5004` | misfire_learn_cell_pick_load_limit_4 | f32 | 1.8 | same | **it** > [63F8] | `0x07A210` misfire_learn_cell_pick |
| `0x0C5008` | misfire_learn_cell_pick_load_limit_5 | f32 | 2.2 | same | **it** > [63F8] | `0x07A210` misfire_learn_cell_pick |
| `0x0C500C` | misfire_learn_spoiled_fuel_correction_judged_limit_low | f32 | 0.837 | same | **it** > [97B4] | `0x07A7E8` misfire_learn_spoiled |
| `0x0C5010` | misfire_learn_spoiled_fuel_correction_judged_limit_high | f32 | 1.164 | same | **it** > [97B4] | `0x07A7E8` misfire_learn_spoiled |
| `0x0C5014` | misfire_learn_allowed_throttle_opening_change_limit | f32 | 0.97 | same | **it** > \|[62F0] - 0\| | `0x07AB36` misfire_learn_allowed |
| `0x0C5018` | misfire_learn_allowed_manifold_mean_change_limit | f32 | 9.76 | same | **it** > \|[6200] - 0\| | `0x07AB36` misfire_learn_allowed |
| `0x0C501C` | misfire_learn_allowed_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x07AB36` misfire_learn_allowed |
| `0x0C5020` | misfire_learn_allowed_misfire_rpm_limit_1 | f32 | 550 | same | 550 or **it** > [A198] | `0x07AB36` misfire_learn_allowed |
| `0x0C5024` | misfire_learn_allowed_misfire_rpm_limit_2 | f32 | 2800 | same | [A198] > 6700 or **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C5028` | misfire_learn_allowed_misfire_rpm_limit_3 | f32 | 550 | same | **it** or 550 > [A198] | `0x07AB36` misfire_learn_allowed |
| `0x0C502C` | misfire_learn_allowed_misfire_rpm_limit_4 | f32 | 6700 | same | [A198] > **it** or 2800 | `0x07AB36` misfire_learn_allowed |
| `0x0C5030` | misfire_learn_allowed_fn_out_limit | f32 | 0.2 | same | [7D68] > **it** | `0x07AB36` misfire_learn_allowed |
| `0x0C5034` | misfire_learn_sample_misfire_cell_rpm_margin | f32 | 100 | same | ([9A8C] - **it**) > [A198]<br>[A198] > ([9A8C] + **it**) | `0x07AF32` misfire_learn_sample |
| `0x0C5038` | misfire_learn_sample_misfire_sig_D_in_use_limit | f32 | 0.1 | same | a cell = smooth([9908], ?, **it**)<br>returns smooth([9908], ?, **it**) | `0x07AF32` misfire_learn_sample |
| `0x0C503C` | misfire_learn_store_limit_low | f32 | 0.125 | same | a cell = word(smooth(?, (? * 0.0152588 + -500), **it**)) | `0x07B05A` misfire_learn_store |
| `0x0C5040` | misfire_snapshot_easy_misfire_snapshot_rpm_limit_low | f32 | 1000 | same | **it** > [9F74] | `0x07B70E` misfire_snapshot_easy |
| `0x0C5044` | misfire_snapshot_easy_misfire_snapshot_rpm_limit_high | f32 | 2000 | same | [9F74] > **it** | `0x07B70E` misfire_snapshot_easy |
| `0x0C5048` | misfire_snapshot_easy_misfire_snapshot_load_limit_low | f32 | 4.7 | same | **it** > [9F78] | `0x07B70E` misfire_snapshot_easy |
| `0x0C504C` | misfire_snapshot_easy_misfire_snapshot_load_limit_high | f32 | 25.09 | same | [9F78] > **it** | `0x07B70E` misfire_snapshot_easy |
| `0x0C5050` | misfire_snapshot_easy_misfire_snapshot_coolant_limit | f32 | 75 | same | **it** > [9F7C] | `0x07B70E` misfire_snapshot_easy |
| `0x0C5054` | ctl7904_init_tail_ctl7904_centre_rec_limit_1 | f32 | 0.028 | same | **it** > [A828]<br>(**it** + -0.01) > [A828] | `0x08C578` p2097_count<br>`0x08C64E` p2097_clear |
| `0x0C5058` | p2097_count_rear_trim_centre_checked_limit | f32 | 0.043 | same | **it** > [A828]<br>(**it** + -0.01) > [A828] | `0x08C578` p2097_count<br>`0x08C64E` p2097_clear |
| `0x0C505C` | ctl7904_filter_start_ctl7904_centre_rec_value_low | f32 | -0.01 | same | (0.043 + **it**) > [A828]<br>(0.028 + **it**) > [A828] | `0x08C64E` p2097_clear |
| `0x0C5060` | ctl7904_init_tail_ctl7904_centre_rec_limit_2 | f32 | -0.024 | same | **it** > [A828]<br>(**it** + 0.004) > [A828] | `0x08C84C` p2096_count<br>`0x08C922` p2096_clear |
| `0x0C5064` | p2096_count_rear_trim_centre_checked_limit | f32 | -0.03 | same | **it** > [A828]<br>(**it** + 0.004) > [A828] | `0x08C84C` p2096_count<br>`0x08C922` p2096_clear |
| `0x0C5068` | ctl7904_filter_start_ctl7904_centre_rec_value_high | f32 | 0.004 | same | (-0.03 + **it**) > [A828]<br>(-0.024 + **it**) > [A828] | `0x08C922` p2096_clear |
| `0x0C506C` | p219a_conditions_rpm_limit | f32 | 550 | same | [6624] > **it** | `0x07D620` p219a_conditions |
| `0x0C5070` | p219a_conditions_coolant_limit | f32 | 70 | same | [6350] > **it** | `0x07D620` p219a_conditions |
| `0x0C5074` | p219a_conditions_intake_air_temp_limit | f32 | 70 | same | **it** > [6364] | `0x07D620` p219a_conditions |
| `0x0C5078` | p219a_conditions_load_cell_delta_limit | f32 | 0.02 | same | **it** > \|[63FC] - 0\| | `0x07D620` p219a_conditions |
| `0x0C507C` | p219a_conditions_fn_out_limit | f32 | 0.2 | same | **it** > [7D68] | `0x07D620` p219a_conditions |
| `0x0C5080` | rec159_detector_1_p219a_roughness_1_before_factor | f32 | 1 | same | ([A24C] * **it**) > [A250]<br>([A24C] * **it**) > [A248] | `0x07DB80` rec159_detector_1 |
| `0x0C5084` | rec159_detector_2_p219a_roughness_1_before_factor | f32 | 0.5 | same | ([A24C] * **it**) > [A250]<br>([A24C] * **it**) > [A248] | `0x07DC04` rec159_detector_2 |
| `0x0C5088` | rec159_window_decide_limit_9 | f32 | -0.16 | same | **it** > ? | `0x07DC88` rec159_window_decide |
| `0x0C508C` | rec159_window_decide_limit_10 | f32 | 0.075 | same | ? > **it** | `0x07DC88` rec159_window_decide |
| `0x0C5090` | rec159_window_decide_limit_11 | f32 | -0.0124 | same | **it** > ? | `0x07DC88` rec159_window_decide |
| `0x0C5094` | rec159_window_decide_limit_12 | f32 | 0 | same | **it** > ? | `0x07DC88` rec159_window_decide |
| `0x0C5098` | lean_rich_judge_allowed_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x071B58` lean_rich_judge_allowed |
| `0x0C509C` | lean_rich_judge_allowed_load_cell_delta_limit | f32 | 0.02 | same | **it** > \|[63FC] - 0\| | `0x071B58` lean_rich_judge_allowed |
| `0x0C50A4` | p0172_count_fn_out_limit | f32 | 0.2 | same | **it** > [7D68] | `0x071D14` p0172_count_permit |
| `0x0C50A8` | lean_count_p0171_trim_limit_lean_margin | f32 | 0 | same | ([97A4] + **it**) > [97B4]<br>([97A8] - **it**) > [97B4] | `0x071F48` lean_count_p0171<br>`0x072108` rich_code_count |
| `0x0C50AC` | lean_code_clear_p0171_fuel_correction_judged_limit | f32 | 1.15 | same | **it** > [97B4] | `0x072066` lean_code_clear_p0171 |
| `0x0C50B0` | rich_code_clear_fuel_correction_judged_limit | f32 | 0.85 | same | **it** > [97B4] | `0x072272` rich_code_clear |
| `0x0C50B4` | lambda_error_lag_fuel_correction_judged_smoothing | f32 | 0.125 | same | [97B4] = smooth([97B0], [97B4], **it**)<br>returns smooth([97B0], [97B4], **it**) | `0x071AFA` lambda_error_lag |
| `0x0C50B8` | vapour_pause_on_trim_coolant_limit_low | f32 | -40 | same | **it** > [6350] | `0x0724C8` vapour_pause_on_trim |
| `0x0C50BC` | vapour_pause_on_trim_coolant_limit_high | f32 | 200 | same | **it** > [6350] | `0x0724C8` vapour_pause_on_trim |
| `0x0C50C0` | vapour_pause_on_trim_rpm_limit | f32 | 0 | same | **it** > [6624] | `0x0724C8` vapour_pause_on_trim |
| `0x0C50C4` | vapour_pause_on_trim_load_limit | f32 | 0 | same | **it** > [63F8] | `0x0724C8` vapour_pause_on_trim |
| `0x0C50C8` | front_stuck_conditions_rear_target_for_stuck_test_margin_high | f32 | 0.2 | same | [934C] > ([933C] + **it**) | `0x06665E` front_stuck_conditions |
| `0x0C50CC` | front_stuck_conditions_rear_target_for_stuck_test_margin_low | f32 | 0.1 | same | ([934C] + **it**) > [933C] | `0x06665E` front_stuck_conditions |
| `0x0C50D0` | front_stuck_conditions_target_trim_for_stuck_test_margin | f32 | 0.0003 | same | [9340] > ([9314] + **it**)<br>[9318] > ([9340] + **it**) | `0x06665E` front_stuck_conditions |
| `0x0C50D4` | front_stuck_conditions_front_stuck_rear_volts_limit_low | f32 | 0.2 | same | **it** > [933C] | `0x06665E` front_stuck_conditions |
| `0x0C50D8` | front_stuck_conditions_front_stuck_rear_volts_limit_high | f32 | 0.7 | same | **it** > [933C] | `0x06665E` front_stuck_conditions |
| `0x0C50DC` | front_stuck_test_coolant_min | f32 | 70 | same | **it** > [6350] | `0x06665E` front_stuck_conditions |
| `0x0C50E0` | front_stuck_test_speed_min | f32 | 20 | same | **it** > [65FC] | `0x06665E` front_stuck_conditions |
| `0x0C50E4` | front_stuck_test_airflow_min | f32 | 6 | same | **it** > [63C4] | `0x06665E` front_stuck_conditions |
| `0x0C50E8` | front_stuck_test_load_change | f32 | 0.02 | same | **it** > \|[63FC] - 0\| | `0x06665E` front_stuck_conditions |
| `0x0C50EC` | front_stuck_conditions_purge_part_for_stuck_test_limit | f32 | 0.2 | same | **it** > [9348] | `0x06665E` front_stuck_conditions |
| `0x0C50F0` | front_stuck_conditions_front_resistance_for_stuck_limit_low | f32 | 0 | same | **it** > [9344]<br>**it** > [40C8] | `0x06665E` front_stuck_conditions<br>`0x066B4C` front_moves_test_allowed |
| `0x0C50F4` | front_stuck_conditions_front_resistance_for_stuck_limit_high | f32 | 50 | same | **it** > [9344]<br>**it** > [40C8] | `0x06665E` front_stuck_conditions<br>`0x066B4C` front_moves_test_allowed |
| `0x0C50F8` | front_stuck_conditions_target_part_for_stuck_test_limit_low | f32 | -1 | same | **it** > [9350] | `0x06665E` front_stuck_conditions |
| `0x0C50FC` | front_stuck_conditions_target_part_for_stuck_test_limit_high | f32 | 1 | same | **it** > [9350] | `0x06665E` front_stuck_conditions |
| `0x0C5100` | front_stuck_low_count_front_o2_lambda_lag_limit | f32 | 0.85 | same | **it** > [6540]<br>[9334] = word(**it**) | `0x066A0C` front_stuck_low_count |
| `0x0C5104` | front_stuck_high_count_front_o2_lambda_lag_limit | f32 | 1.15 | same | [6540] > **it**<br>[9336] = word(**it**) | `0x066ABC` front_stuck_high_count |
| `0x0C5108` | front_moves_judge_front_signal_min_margin | f32 | 0.002 | same | ([9328] + **it**) > [9324]<br>[9338] = word(**it**) | `0x066BB0` front_moves_judge |
| `0x0C510C` | front_o2_data_conditions_outside_pressure_limit | f32 | 563 | same | **it** > [6898] | `0x067D18` front_o2_data_conditions |
| `0x0C5110` | front_o2_data_conditions_limit_5 | f32 | 0 | same | **it** > ? | `0x067D18` front_o2_data_conditions |
| `0x0C5114` | front_o2_data_conditions_limit_6 | f32 | 50 | same | **it** > ? | `0x067D18` front_o2_data_conditions |
| `0x0C5118` | front_o2_conditions_pack_coolant_limit_1 | f32 | 0 | same | **it** or 0 > [6350] | `0x067B38` front_o2_conditions_pack |
| `0x0C511C` | front_o2_conditions_pack_coolant_limit_2 | f32 | 0 | same | 0 or **it** > [6350] | `0x067B38` front_o2_conditions_pack |
| `0x0C5120` | front_o2_conditions_pack_rpm_limit_1 | f32 | 1000 | same | **it** or 1000 > [6624] | `0x067B38` front_o2_conditions_pack |
| `0x0C5124` | front_o2_conditions_pack_rpm_limit_2 | f32 | 10000 | same | **it** or 10000 > [6624] | `0x067B38` front_o2_conditions_pack |
| `0x0C5128` | front_o2_conditions_pack_rpm_limit_3 | f32 | 1000 | same | 1000 or **it** > [6624]<br>1000 or **it** > [6624] | `0x067B38` front_o2_conditions_pack<br>`0x068304` o2mon_drive_data_conditions |
| `0x0C512C` | front_o2_conditions_pack_rpm_limit_4 | f32 | 10000 | same | 10000 or **it** > [6624]<br>10000 or **it** > [6624] | `0x067B38` front_o2_conditions_pack<br>`0x068304` o2mon_drive_data_conditions |
| `0x0C5130` | front_o2_conditions_pack_front_o2_airflow_smooth_limit_1 | f32 | 10 | same | **it** or 5 > [9358] | `0x067B38` front_o2_conditions_pack |
| `0x0C5134` | front_o2_conditions_pack_front_o2_airflow_smooth_limit_2 | f32 | 100 | same | **it** or 100 > [9358] | `0x067B38` front_o2_conditions_pack |
| `0x0C5138` | front_o2_conditions_pack_front_o2_airflow_smooth_limit_3 | f32 | 5 | same | 10 or **it** > [9358]<br>10 or **it** > [9358] | `0x067B38` front_o2_conditions_pack<br>`0x068304` o2mon_drive_data_conditions |
| `0x0C513C` | front_o2_conditions_pack_front_o2_airflow_smooth_limit_4 | f32 | 100 | same | 100 or **it** > [9358]<br>100 or **it** > [9358] | `0x067B38` front_o2_conditions_pack<br>`0x068304` o2mon_drive_data_conditions |
| `0x0C5140` | front_o2_data_conditions_limit_7 | f32 | 0 | same | **it** > ? | `0x067D18` front_o2_data_conditions |
| `0x0C5144` | front_o2_data_conditions_limit_8 | f32 | 2 | same | **it** > ? | `0x067D18` front_o2_data_conditions |
| `0x0C5148` | front_o2_data_conditions_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x067D18` front_o2_data_conditions |
| `0x0C514C` | o2mon_airflow_smooth_front_o2_airflow_smooth_smoothing | f32 | 1 | same | [9358] = smooth([63C4], [9358], **it**)<br>returns smooth([63C4], [9358], **it**) | `0x068096` o2mon_airflow_smooth |
| `0x0C5150` | o2mon_airflow_smooth_smoothing | f32 | 1 | same | smooth([63C4], [9358], 1 or **it**) | `0x068096` o2mon_airflow_smooth |
| `0x0C5154` | o2mon_lambda_copies_front_lambda_smoothed_half_smoothing | f32 | 0.5 | same | [938C] = limit(smooth([653C], [938C], **it**), 0.75 to (1 + 1)) | `0x0680C0` o2mon_lambda_copies |
| `0x0C5158` | o2mon_lambda_copies_front_lambda_smoothed_tenth_smoothing | f32 | 0.1 | same | [9364] = smooth([653C], [9364], **it**) or smooth(?, [9364], **it**) | `0x0680C0` o2mon_lambda_copies |
| `0x0C515C` | o2mon_lambda_copies_front_lambda_plain_smoothing | f32 | 1 | same | [9368] = smooth([653C], [9368], **it**) or smooth(?, [9368], **it**) | `0x0680C0` o2mon_lambda_copies |
| `0x0C5160` | o2mon_average_extremes_front_lambda_mean_15_limit | f32 | 0.001 | same | ([9360] - [936C]) > **it**<br>([9374] - [9360]) > **it** | `0x06819E` o2mon_average_extremes |
| `0x0C5164` | front_sharp_collect_permit_limit_low | f32 | 0.2 | same | **it** > ? | `0x06847E` front_sharp_collect_permit |
| `0x0C5168` | o2mon_drive_data_conditions_load_cell_delta_limit | f32 | 0.02 | same | **it** > \|[63FC] - 0\| | `0x068304` o2mon_drive_data_conditions |
| `0x0C516C` | o2mon_drive_data_conditions_rpm_limit_low | f32 | 1000 | same | **it** or 1000 > [6624] | `0x068304` o2mon_drive_data_conditions |
| `0x0C5170` | o2mon_drive_data_conditions_rpm_limit_high | f32 | 10000 | same | **it** or 10000 > [6624] | `0x068304` o2mon_drive_data_conditions |
| `0x0C5174` | o2mon_drive_data_conditions_front_o2_airflow_smooth_limit_low | f32 | 10 | same | **it** or 5 > [9358] | `0x068304` o2mon_drive_data_conditions |
| `0x0C5178` | o2mon_drive_data_conditions_front_o2_airflow_smooth_limit_high | f32 | 100 | same | **it** or 100 > [9358] | `0x068304` o2mon_drive_data_conditions |
| `0x0C517C` | front_sharp_collect_permit_limit_high | f32 | 4.5 | same | ? > **it** | `0x06847E` front_sharp_collect_permit |
| `0x0C5180` | front_sharp_sums_front_sharp_airflow_change_limit | f32 | 10000 | same | **it** > [9388] | `0x0685C0` front_sharp_sums |
| `0x0C5184` | o2mon_lambda_fast_limit | f32 | 0.001 | same | **it** > ? | `0x068844` o2mon_lambda_fast |
| `0x0C5188` | o2mon_lambda_fast_front_lambda_for_levels_smoothing_1 | f32 | 1 | same | [93A4] = limit(smooth([654C], [93A4], **it**), 0.75 to (1 + 1))<br>returns limit(smooth([654C], [93A4], **it**), 0.75 to (1 + 1)) | `0x068844` o2mon_lambda_fast |
| `0x0C518C` | o2mon_lambda_fast_front_lambda_for_levels_smoothing_2 | f32 | 1 | same | smooth(?, [93A4], 1 or **it**) | `0x068844` o2mon_lambda_fast |
| `0x0C5190` | o2mon_lambda_steps_front_lambda_for_levels_limit | f32 | 0.001 | same | word(limit((([93A4] + -1) / **it**), -32768 to 32767)) > 0<br>[9462] = word(limit((([93A4] + -1) / **it**), -32768 to 32767))<br>[9462] = (word(limit((([93A4] + -1) / **it**), -32768 to 32767)) + -1) | `0x0688A6` o2mon_lambda_steps |
| `0x0C5194` | o2mon_lambda_second_front_lambda_for_swings_smoothing | f32 | 1 | same | [93D0] = limit(smooth([654C], [93D0], **it**), 0.75 to (1 + 1))<br>returns limit(smooth([654C], [93D0], **it**), 0.75 to (1 + 1)) | `0x068C62` o2mon_lambda_second |
| `0x0C5198` | o2mon_side_and_extremes_front_lambda_for_swings_limit | f32 | 0.0001 | same | ([93D0] - [93C8]) > **it**<br>([93CC] - [93D0]) > **it** | `0x068CAC` o2mon_side_and_extremes |
| `0x0C519C` | o2mon_lambda_crossed_target_limit | f32 | 1 | same | **it** > \|? - ?\| | `0x068D92` o2mon_lambda_crossed_target |
| `0x0C51A0` | o2mon_side_time_compare_front_swing_ms_one_side_limit_high | f32 | 90000 | same | **it** or 4000 > ([93C0] + [93DC]) | `0x068F62` o2mon_rise_fall_time_compare |
| `0x0C51A4` | o2mon_side_time_compare_front_swing_ms_one_side_limit_low | f32 | 4000 | same | 90000 or **it** > ([93C0] + [93DC])<br>**it** > ([947E] * 8 + 0) | `0x068F62` o2mon_rise_fall_time_compare |
| `0x0C51A8` | front_o2_test_gate_outside_pressure_limit | f32 | 563 | same | **it** > [6898] | `0x0693EC` front_o2_test_gate |
| `0x0C51AC` | front_o2_test_gate_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x0693EC` front_o2_test_gate |
| `0x0C51B0` | front_o2_test_conditions_speed_limit | f32 | 40 | same | **it** > [65FC]<br>(**it** - 10) > [65FC] | `0x069158` front_o2_test_conditions |
| `0x0C51B4` | front_o2_test_conditions_speed_margin | f32 | 10 | same | (40 - **it**) > [65FC] | `0x069158` front_o2_test_conditions |
| `0x0C51B8` | front_o2_test_conditions_rpm_limit_low | f32 | 1000 | same | **it** > [6624] | `0x069158` front_o2_test_conditions |
| `0x0C51BC` | front_o2_test_conditions_rpm_limit_high | f32 | 4000 | same | **it** > [6624] | `0x069158` front_o2_test_conditions |
| `0x0C51C0` | front_o2_test_conditions_airflow_limit_low | f32 | 10 | same | **it** > [63C4] | `0x069158` front_o2_test_conditions |
| `0x0C51C4` | front_o2_test_conditions_airflow_limit_high | f32 | 40 | same | **it** > [63C4] | `0x069158` front_o2_test_conditions |
| `0x0C51C8` | front_o2_test_conditions_catalyst_heat_est_limit | f32 | 450 | same | **it** > [6B30]<br>(**it** - 440) > [6B30] | `0x069158` front_o2_test_conditions |
| `0x0C51CC` | front_o2_test_conditions_catalyst_heat_est_margin | f32 | 440 | same | (450 - **it**) > [6B30] | `0x069158` front_o2_test_conditions |
| `0x0C51D0` | front_o2_test_conditions_front_test_load_change_limit | f32 | 100 | same | **it** > [935C] | `0x069158` front_o2_test_conditions |
| `0x0C51D4` | front_o2_test_gate_limit_7 | f32 | 0.2 | same | **it** > ? | `0x0693EC` front_o2_test_gate |
| `0x0C51D8` | front_o2_test_conditions_vapour_valve_share_limit | f32 | 1 | same | **it** > \|[69F0] - [94BC]\| | `0x069158` front_o2_test_conditions |
| `0x0C51DC` | front_o2_test_conditions_vapour_flow_gps_limit | f32 | 1 | same | **it** > \|[69F4] - [94C0]\| | `0x069158` front_o2_test_conditions |
| `0x0C51E0` | front_o2_test_gate_limit_8 | f32 | 1.1 | same | ? > **it** | `0x0693EC` front_o2_test_gate |
| `0x0C51E4` | front_o2_test_gate_limit_9 | f32 | 0.9 | same | **it** > ? | `0x0693EC` front_o2_test_gate |
| `0x0C51E8` | front_o2_test_gate_front_half_swing_middle_limit_high | f32 | 1.05 | same | [9414] > **it** | `0x0693EC` front_o2_test_gate |
| `0x0C51EC` | front_o2_test_gate_front_half_swing_middle_limit_low | f32 | 0.95 | same | **it** > [9414] | `0x0693EC` front_o2_test_gate |
| `0x0C51F0` | front_o2_swing_middle_prepare_front_test_centre_lambda_ceiling | f32 | 1.1 | same | [93E4] = limit(smooth([76D4], [93E4], 1), 0.9 to **it**) | `0x069856` front_o2_swing_middle_prepare |
| `0x0C51F4` | front_o2_swing_middle_prepare_front_test_centre_lambda_floor | f32 | 0.9 | same | [93E4] = limit(smooth([76D4], [93E4], 1), **it** to 1.1) | `0x069856` front_o2_swing_middle_prepare |
| `0x0C51F8` | front_o2_swing_middle_prepare_front_test_centre_lambda_smoothing | f32 | 1 | same | [93E4] = limit(smooth([76D4], [93E4], **it**), 0.9 to 1.1) | `0x069856` front_o2_swing_middle_prepare |
| `0x0C51FC` | front_o2_swing_middle_prepare_front_o2_signal_smooth_smoothing | f32 | 0.25 | same | [93E8] = smooth([77C8], [93E8], **it**) or smooth(?, [93E8], **it**) | `0x069856` front_o2_swing_middle_prepare |
| `0x0C5200` | front_o2_swing_middle_prepare_front_test_middle_lambda_step_up | f32 | 0 | same | [93EC] = ([93E8] + **it**) | `0x069856` front_o2_swing_middle_prepare |
| `0x0C5204` | front_o2_swing_middle_prepare_front_target_slow_mean_smoothing | f32 | 1 | same | [93F0] = smooth([77C8], [93F0], **it**) or smooth(?, [93F0], **it**)<br>returns smooth([77C8], [93F0], **it**) or smooth(?, [93F0], **it**) | `0x069856` front_o2_swing_middle_prepare |
| `0x0C51F0` | front_o2_test_averages_front_test_fuel_centre_ceiling | f32 | 1.1 | same | [93E4] = limit(smooth([76D4], [93E4], 1), 0.9 to **it**) | `0x069856` front_o2_test_averages |
| `0x0C51F4` | front_o2_test_averages_front_test_fuel_centre_floor | f32 | 0.9 | same | [93E4] = limit(smooth([76D4], [93E4], 1), **it** to 1.1) | `0x069856` front_o2_test_averages |
| `0x0C51F8` | front_o2_test_averages_front_test_fuel_centre_smoothing | f32 | 1 | same | [93E4] = limit(smooth([76D4], [93E4], **it**), 0.9 to 1.1) | `0x069856` front_o2_test_averages |
| `0x0C51FC` | front_o2_test_averages_front_o2_signal_smooth_smoothing | f32 | 0.25 | same | [93E8] = smooth([77C8], [93E8], **it**) or smooth(?, [93E8], **it**) | `0x069856` front_o2_test_averages |
| `0x0C5200` | front_o2_test_averages_front_test_middle_lambda_step_up | f32 | 0 | same | [93EC] = ([93E8] + **it**) | `0x069856` front_o2_test_averages |
| `0x0C5204` | front_o2_test_averages_front_target_slow_mean_smoothing | f32 | 1 | same | [93F0] = smooth([77C8], [93F0], **it**) or smooth(?, [93F0], **it**)<br>returns smooth([77C8], [93F0], **it**) or smooth(?, [93F0], **it**) | `0x069856` front_o2_test_averages |
| `0x0C5208` | o2test_afc_step_hold_limit_3 | f32 | 2 | same | \|? - ?\| > **it** | `0x0699AC` o2test_afc_step_hold |
| `0x0C520C` | o2test_afc_step_hold_limit_4 | f32 | 2 | same | ? > **it** | `0x0699AC` o2test_afc_step_hold |
| `0x0C5210` | o2test_afc_step_hold_front_test_fuel_centre_limit_low | f32 | 0 | same | [93E4] > **it** | `0x0699AC` o2test_afc_step_hold |
| `0x0C5214` | o2test_afc_step_hold_front_test_fuel_centre_limit_high | f32 | 2 | same | **it** > [93E4] | `0x0699AC` o2test_afc_step_hold |
| `0x0C5218` | o2test_middle_and_turn_mark_value | f32 | 0.01 | same | [940C] = **it**<br>[9410] = **it** | `0x069C80` o2test_middle_and_turn_mark |
| `0x0C521C` | o2test_middle_and_turn_mark_factor | f32 | 0.25 | same | [940C] = (([93F8] - [93F4]) * **it**)<br>[9410] = (([9408] - [9400]) * **it**) | `0x069C80` o2test_middle_and_turn_mark |
| `0x0C5220` | o2test_centre_correction_front_half_swing_middle_limit_1 | f32 | 1 | same | ([9414] - [93F0]) > **it** | `0x069D38` o2test_centre_correction |
| `0x0C5224` | o2test_centre_correction_o2test_swing_centre_shift_factor | f32 | 1 | same | [9418] = ([9418] + ([9414] - [93F0]) * **it**) | `0x069D38` o2test_centre_correction |
| `0x0C5228` | o2test_centre_correction_front_half_swing_middle_limit_2 | f32 | -1 | same | **it** > ([9414] - [93F0]) | `0x069D38` o2test_centre_correction |
| `0x0C522C` | o2test_centre_correction_o2test_swing_centre_shift_number_1 | f32 | 1 | same | ([9418] + ? * 1 or **it** or 1 or 1) | `0x069D38` o2test_centre_correction |
| `0x0C5230` | o2test_centre_correction_front_half_swing_middle_limit_3 | f32 | 0.025 | same | ([9414] - [93EC]) > **it** | `0x069D38` o2test_centre_correction |
| `0x0C5234` | o2test_centre_correction_o2test_swing_centre_shift_number_2 | f32 | 1 | same | ([9418] + ? * 1 or 1 or **it** or 1) | `0x069D38` o2test_centre_correction |
| `0x0C5238` | o2test_centre_correction_front_half_swing_middle_limit_4 | f32 | -0.025 | same | **it** > ([9414] - [93EC]) | `0x069D38` o2test_centre_correction |
| `0x0C523C` | o2test_centre_correction_o2test_swing_centre_shift_number_3 | f32 | 1 | same | ([9418] + ? * 1 or 1 or 1 or **it**) | `0x069D38` o2test_centre_correction |
| `0x0C5240` | front_o2_test_delay_average_limit_high | f32 | 10 | same | [9434] > **it**<br>[9454] > **it** | `0x06A2E0` front_o2_test_delay_average |
| `0x0C5244` | front_o2_test_delay_average_swing_a_highest_now_factor | f32 | 0.5 | same | (([93F8] - [93F4]) * **it**) > ([93FC] - [93F8]) | `0x06A2E0` front_o2_test_delay_average |
| `0x0C5248` | front_o2_test_delay_average_limit_low | f32 | 5 | same | **it** > ([9424] - [9428])<br>**it** > ([9444] - [9448]) | `0x06A2E0` front_o2_test_delay_average |
| `0x0C524C` | front_o2_test_delay_average_swing_b_highest_now_factor | f32 | 0.5 | same | (([9408] - [9400]) * **it**) > ([9400] - [9404]) | `0x06A2E0` front_o2_test_delay_average |
| `0x0C5250` | front_o2_verdict_limit_low | f32 | 0.1 | same | [9384] > **it** or 0.25 | `0x06A61C` front_o2_verdict |
| `0x0C5254` | front_o2_verdict_front_rich_turn_extra_ms_limit_1 | f32 | 150 | same | [93B0] > **it** or 1000 | `0x06A61C` front_o2_verdict |
| `0x0C5258` | front_o2_verdict_front_rich_turn_still_ms_limit_low | f32 | 200 | same | [93B8] > **it** or 1000 | `0x06A61C` front_o2_verdict |
| `0x0C525C` | front_o2_verdict_front_lean_turn_extra_ms_limit_1 | f32 | 100 | same | [93B4] > **it** or 1000 | `0x06A61C` front_o2_verdict |
| `0x0C5260` | front_o2_verdict_front_o2_lean_turn_ms_limit_low | f32 | 150 | same | [93BC] > **it** or 1000 | `0x06A61C` front_o2_verdict |
| `0x0C5264` | front_o2_verdict_front_rich_turn_extra_ms_limit_2 | f32 | 10 | same | [93B0] > **it** or 1000 | `0x06A61C` front_o2_verdict |
| `0x0C5268` | front_o2_verdict_front_swing_share_limit_1 | f32 | 0.39 | same | **it** or 0.01 > [93C4] | `0x06A61C` front_o2_verdict |
| `0x0C526C` | front_o2_verdict_front_lean_turn_extra_ms_limit_2 | f32 | 10 | same | [93B4] > **it** or 1000 | `0x06A61C` front_o2_verdict |
| `0x0C5270` | front_o2_verdict_front_swing_share_limit_2 | f32 | 0.63 | same | [93C4] > **it** or 0.99 | `0x06A61C` front_o2_verdict |
| `0x0C5274` | front_o2_verdict_limit_high | f32 | 0.25 | same | [9384] > 0.1 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C5278` | front_o2_verdict_front_rich_turn_extra_ms_limit_3 | f32 | 1000 | same | [93B0] > 150 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C527C` | front_o2_verdict_front_rich_turn_still_ms_limit_high | f32 | 1000 | same | [93B8] > 200 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C5280` | front_o2_verdict_front_lean_turn_extra_ms_limit_3 | f32 | 1000 | same | [93B4] > 100 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C5284` | front_o2_verdict_front_o2_lean_turn_ms_limit_high | f32 | 1000 | same | [93BC] > 150 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C5288` | front_o2_verdict_front_rich_turn_extra_ms_limit_4 | f32 | 1000 | same | [93B0] > 10 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C528C` | front_o2_verdict_front_swing_share_limit_3 | f32 | 0.01 | same | 0.39 or **it** > [93C4] | `0x06A61C` front_o2_verdict |
| `0x0C5290` | front_o2_verdict_front_lean_turn_extra_ms_limit_4 | f32 | 1000 | same | [93B4] > 10 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C5294` | front_o2_verdict_front_swing_share_limit_4 | f32 | 0.99 | same | [93C4] > 0.63 or **it** | `0x06A61C` front_o2_verdict |
| `0x0C529C` | dtc_P0134_front_o2_cold_front_heater_duty_p0134_limit | f32 | 70 | same | **it** > [9564] | `0x06C2A8` dtc_P0134_front_o2_cold |
| `0x0C52A0` | dtc_P0134_front_o2_cold_front_o2_resistance_ohms_limit | f32 | 500 | same | [40C8] > **it** | `0x06C2A8` dtc_P0134_front_o2_cold |
| `0x0C52A4` | front_heater_line_count_front_heater_duty_smoothed_limit_high | f32 | 87.5 | same | **it** > [5C14] | `0x06B8B6` front_heater_line_count |
| `0x0C52A8` | front_heater_line_count_front_heater_duty_smoothed_limit_low | f32 | 12.5 | same | **it** > [5C14] | `0x06B8B6` front_heater_line_count |
| `0x0C52AC` | p0030_judge_front_o2_resistance_ohms_limit | f32 | 50 | same | [40C8] > **it**<br>[9542] = word(**it**) | `0x06B5CC` p0030_judge |
| `0x0C52B0` | p0140_permit_a_p0140_rear_target_margin_high | f32 | 0.55 | same | (**it** + 0.05) > [A410]<br>**it** > [A3E4]<br>[A404] = word(**it**) | `0x080E92` p0140_permit_a<br>`0x081120` p0140_highest_verdict |
| `0x0C52B4` | p0140_permit_a_p0140_rear_target_margin_low | f32 | 0.05 | same | (0.55 + **it**) > [A410] | `0x080E92` p0140_permit_a |
| `0x0C52B8` | p0140_permit_a_airflow_limit | f32 | 10 | same | **it** > [63C4] | `0x080E92` p0140_permit_a |
| `0x0C52BC` | p0140_permit_a_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x080E92` p0140_permit_a |
| `0x0C52C0` | p0140_low_arm_cut_start_rpm_limit | f32 | 1600 | same | [A3D8] > **it** | `0x081038` p0140_highest_arm |
| `0x0C52C4` | p0140_high_verdict_p0140_lowest_volts_now_limit | f32 | 0.15 | same | [A3E8] > **it**<br>[A406] = word(**it**) | `0x081468` p0140_lowest_verdict |
| `0x0C52C8` | p0140_service_verdict_p0140_lowest_volts_now_margin | f32 | 0.1 | same | ([A3E8] + **it**) > [A3E4]<br>[A40C] = word(**it**) | `0x081626` p0140_service_verdict |
| `0x0C52CC` | p0140_service_verdict_limit | f32 | 0.55 | same | **it** > [A3E4]<br>[A408] = word(**it**) | `0x081626` p0140_service_verdict |
| `0x0C52D0` | p0140_service_verdict_p0140_lowest_volts_now_limit | f32 | 0.15 | same | [A3E8] > **it**<br>[A40A] = word(**it**) | `0x081626` p0140_service_verdict |
| `0x0C52D4` | rear_fall_allowed_catalyst_heat_est_limit | f32 | 0 | same | **it** > [6B30] | `0x082CF4` rear_fall_allowed |
| `0x0C52D8` | exhaust_temp_fuel_part_exhaust_temp_running_share_smoothing | f32 | 1 | same | [A454] = smooth(1, [A454], **it**) | `0x082D76` exhaust_temp_fuel_part |
| `0x0C52DC` | exhaust_temp_start_coolant_limit | f32 | 75 | same | **it** > [6350] | `0x082EC2` exhaust_temp_start |
| `0x0C52E0` | exhaust_temp_start_coolant_at_engine_stop_2_limit | f32 | 5 | same | ([218C] - [6350]) > **it** | `0x082EC2` exhaust_temp_start |
| `0x0C52E4` | exhaust_temp_start_engine_off_seconds_keyon_limit | f32 | 900 | same | [8EAC] > **it** | `0x082EC2` exhaust_temp_start |
| `0x0C52E8` | exhaust_temp_start_coldest_temp_since_start_limit | f32 | 20 | same | **it** > [682C] | `0x082EC2` exhaust_temp_start |
| `0x0C52EC` | exhaust_temp_start_exhaust_temp_start_value | f32 | 175 | same | [A464] = **it** | `0x082EC2` exhaust_temp_start |
| `0x0C52F0` | exhaust_temp_step1_coldest_temp_since_start_limit | f32 | -200 | same | **it** > [682C] | `0x082FF0` exhaust_temp_step1 |
| `0x0C52F4` | exhaust_temp_step1_exhaust_temp_gap_limit_low | f32 | -1000 | same | **it** > [A458] | `0x082FF0` exhaust_temp_step1 |
| `0x0C52F8` | exhaust_temp_step1_exhaust_temp_gap_smoothing | f32 | 1 | same | [A458] = smooth(([A45C] - [A46C]), [A458], **it**) | `0x082FF0` exhaust_temp_step1 |
| `0x0C52FC` | exhaust_temp_step1_airflow_limit | f32 | 9 | same | **it** > [63C4] | `0x082FF0` exhaust_temp_step1 |
| `0x0C5300` | exhaust_temp_step1_exhaust_temp_lag_factor_value_1 | f32 | 0.001 | same | [A468] = **it** or 0.0004 or 0.0015 or 0.0013 | `0x082FF0` exhaust_temp_step1 |
| `0x0C5304` | exhaust_temp_step1_rear_test_fuel_flow_limit | f32 | 30 | same | [A450] > **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C5308` | exhaust_temp_step1_exhaust_temp_sensor_part_limit | f32 | 300 | same | **it** > [A474] | `0x082FF0` exhaust_temp_step1 |
| `0x0C530C` | exhaust_temp_step1_exhaust_temp_lag_factor_value_2 | f32 | 0.0004 | same | [A468] = 0.001 or **it** or 0.0015 or 0.0013 | `0x082FF0` exhaust_temp_step1 |
| `0x0C5310` | exhaust_temp_step1_exhaust_temp_lag_factor_value_3 | f32 | 0.0015 | same | [A468] = 0.001 or 0.0004 or **it** or 0.0013 | `0x082FF0` exhaust_temp_step1 |
| `0x0C5314` | exhaust_temp_step1_exhaust_temp_lag_factor_value_4 | f32 | 0.0013 | same | [A468] = 0.001 or 0.0004 or 0.0015 or **it** | `0x082FF0` exhaust_temp_step1 |
| `0x0C5318` | exhaust_temp_step1_exhaust_temp_running_share_limit | f32 | 0.9 | same | **it** > [A454] | `0x082FF0` exhaust_temp_step1 |
| `0x0C531C` | exhaust_temp_step1_exhaust_temp_gap_limit_high | f32 | 1000 | same | **it** > [A458] | `0x082FF0` exhaust_temp_step1 |
| `0x0C5330` | exhaust_temp_step2_rear_heater_power_share_limit | f32 | 14 | same | [A460] > **it** | `0x0831AC` exhaust_temp_step2 |
| `0x0C5334` | exhaust_temp_step2_exhaust_temp_sensor_part_margin | f32 | 0 | same | [A474] > ([A46C] + **it**) | `0x0831AC` exhaust_temp_step2 |
| `0x0C5338` | exhaust_temp_step2_exhaust_temp_sensor_part_smoothing | f32 | 0.004 | same | [A474] = max([A46C], smooth([A470], [A474], **it**)) | `0x0831AC` exhaust_temp_step2 |
| `0x0C533C` | exhaust_temp_step2_exhaust_temp_heater_aim_smoothing_1 | f32 | 0.003 | same | smooth([A470], [A474], 0.004 or 0.003 or **it**) | `0x0831AC` exhaust_temp_step2 |
| `0x0C5340` | exhaust_temp_step2_exhaust_temp_heater_aim_smoothing_2 | f32 | 0.003 | same | smooth([A470], [A474], 0.004 or **it** or 0.003) | `0x0831AC` exhaust_temp_step2 |
| `0x0C5344` | exhaust_temp_step2_rear_test_fuel_flow_limit | f32 | 1000 | same | **it** > [A450] | `0x0831AC` exhaust_temp_step2 |
| `0x0C5348` | exhaust_temp_step3_exhaust_temp_speed_lagged_smoothing | f32 | 1 | same | [A478] = smooth([65FC], [A478], **it**) | `0x0832F8` exhaust_temp_step3 |
| `0x0C534C` | exhaust_temp_step3_speed_smoothing | f32 | 0.001 | same | smooth([65FC], [A478], 1 or **it**) | `0x0832F8` exhaust_temp_step3 |
| `0x0C5350` | catalyst_rear_fall_time_rear_volts_639c_for_catalyst_limit | f32 | 0.55 | same | **it** > [98D0]<br>**it** > [98D4]<br>**it** > [A4A4] | `0x0742C4` catalyst_rear_fall_time<br>`0x0833A4` rear_fall_zone |
| `0x0C5354` | catalyst_rear_fall_time_rear_volts_unfiltered_for_limit_1 | f32 | 0.5 | same | **it** > [98D4]<br>**it** > [A4A4] | `0x0742C4` catalyst_rear_fall_time<br>`0x0833A4` rear_fall_zone |
| `0x0C5358` | catalyst_rear_fall_time_rear_volts_unfiltered_for_limit_2 | f32 | 0.15 | same | **it** > [98D4]<br>**it** > [A4A4] | `0x0742C4` catalyst_rear_fall_time<br>`0x0833A4` rear_fall_zone |
| `0x0C535C` | catalyst_rear_fall_time_rear_volts_unfiltered_for_limit_3 | f32 | 0.2 | same | **it** > [98D4]<br>**it** > [A4A4] | `0x0742C4` catalyst_rear_fall_time<br>`0x0833A4` rear_fall_zone |
| `0x0C5360` | rear_fall_arm_cut_start_temp_estimate_limit_high | f32 | 450 | same | -1000 or **it** > [A3DC] | `0x08356C` rear_fall_arm |
| `0x0C5364` | rear_fall_arm_cut_start_temp_estimate_limit_low | f32 | -1000 | same | **it** or 450 > [A3DC] | `0x08356C` rear_fall_arm |
| `0x0C5368` | rear_fall_ect_limit_high | f32 | 70 | same | a cell = 0 or **it** | `0x082B84` rear_fall_ect_limit |
| `0x0C536C` | rear_fall_ect_limit_low | f32 | 0 | same | a cell = **it** or 70 | `0x082B84` rear_fall_ect_limit |
| `0x0C5370` | rear_rise_allowed_catalyst_heat_est_limit | f32 | 0 | same | **it** > [6B30] | `0x083ADC` rear_rise_allowed |
| `0x0C5374` | rear_rise_zone_rear_rise_volts_limit_1 | f32 | 0.55 | same | [A4E0] > **it**<br>**it** > [A4E0] | `0x083B6C` rear_rise_zone<br>`0x08406E` rear_rise_verdict |
| `0x0C5378` | rear_rise_zone_rear_rise_volts_limit_2 | f32 | 0.5 | same | [A4E0] > **it** | `0x083B6C` rear_rise_zone |
| `0x0C537C` | rear_rise_zone_rear_rise_volts_limit_3 | f32 | 0.25 | same | [A4E0] > **it** | `0x083B6C` rear_rise_zone |
| `0x0C5380` | rear_rise_zone_rear_rise_volts_limit_4 | f32 | 0.3 | same | [A4E0] > **it** | `0x083B6C` rear_rise_zone |
| `0x0C5384` | rear_rise_jump_limit | f32 | 0.1 | same | **it** > \|[A4C4] - [A4E8]\| | `0x083DF0` rear_rise_jump_check |
| `0x0C5388` | rear_rise_jump_rear_rise_largest_limit | f32 | 0.1 | same | **it** > ([A4C8] - [A4CC]) | `0x083DF0` rear_rise_jump_check |
| `0x0C538C` | rear_rise_give_up_front_o2_lambda_lag_limit | f32 | 0.0996 | same | **it** > \|[6540] - [77C8]\| | `0x083F8E` rear_rise_give_up |
| `0x0C5390` | rear_stuck_rich_arm_rear_cut_volts_limit_high | f32 | 0.55 | same | [A51C] > **it** or 0.1 | `0x08447A` rear_stuck_rich_arm |
| `0x0C5394` | rear_stuck_rich_arm_rear_cut_volts_limit_low | f32 | 0.1 | same | [A51C] > 0.55 or **it** | `0x08447A` rear_stuck_rich_arm |
| `0x0C5398` | rear_stuck_rich_arm_rpm_limit_1 | f32 | 1600 | same | [6624] > **it** or 1600 | `0x08447A` rear_stuck_rich_arm |
| `0x0C539C` | rear_stuck_rich_arm_rpm_limit_2 | f32 | 1600 | same | [6624] > 1600 or **it** | `0x08447A` rear_stuck_rich_arm |
| `0x0C53A0` | rear_stuck_rich_arm_exhaust_temp_estimate_limit_high | f32 | 450 | same | [A484] > **it** or -1000 | `0x08447A` rear_stuck_rich_arm |
| `0x0C53A4` | rear_stuck_rich_arm_exhaust_temp_estimate_limit_low | f32 | -1000 | same | [A484] > 450 or **it** | `0x08447A` rear_stuck_rich_arm |
| `0x0C53A8` | rear_stuck_rich_arm_coolant_limit_high | f32 | 70 | same | [6350] > **it** or 0 | `0x08447A` rear_stuck_rich_arm |
| `0x0C53AC` | rear_stuck_rich_arm_coolant_limit_low | f32 | 0 | same | [6350] > 70 or **it** | `0x08447A` rear_stuck_rich_arm |
| `0x0C53B0` | rear_stuck_rich_count_rear_cut_volts_limit_1 | f32 | 0.5 | same | [A51C] > **it** or 0.5 | `0x0846BE` rear_stuck_rich_count |
| `0x0C53B4` | rear_stuck_rich_count_rear_cut_volts_limit_2 | f32 | 0.5 | same | [A51C] > 0.5 or **it** | `0x0846BE` rear_stuck_rich_count |
| `0x0C53B8` | rear_stuck_rich_rebound_rear_cut_volts_limit_1 | f32 | 1 | same | ([A51C] - [A504]) > **it** or 1 | `0x08477C` rear_stuck_rich_rebound |
| `0x0C53BC` | rear_stuck_rich_rebound_rear_cut_volts_limit_2 | f32 | 1 | same | ([A51C] - [A504]) > 1 or **it** | `0x08477C` rear_stuck_rich_rebound |
| `0x0C53C0` | rear_stuck_lean_arm_rear_lean_test_volts_limit_1 | f32 | 0.15 | same | **it** or 0.15 > [A530] | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53C4` | rear_stuck_lean_arm_rear_lean_test_volts_limit_2 | f32 | 0.15 | same | 0.15 or **it** > [A530] | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53C8` | rear_stuck_lean_arm_rpm_limit_1 | f32 | 500 | same | [6624] > **it** or 500 | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53CC` | rear_stuck_lean_arm_rpm_limit_2 | f32 | 500 | same | [6624] > 500 or **it** | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53D0` | rear_stuck_lean_arm_exhaust_temp_estimate_limit_high | f32 | 450 | same | [A484] > **it** or -1000 | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53D4` | rear_stuck_lean_arm_exhaust_temp_estimate_limit_low | f32 | -1000 | same | [A484] > 450 or **it** | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53D8` | rear_stuck_lean_arm_coolant_limit_high | f32 | 70 | same | [6350] > **it** or 0 | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53DC` | rear_stuck_lean_arm_coolant_limit_low | f32 | 0 | same | [6350] > 70 or **it** | `0x084B1A` rear_stuck_lean_arm |
| `0x0C53E0` | rear_stuck_lean_verdict_rear_lean_test_volts_limit_1 | f32 | 0.3 | same | **it** or 0.3 > [A530] | `0x084CD4` rear_stuck_lean_verdict |
| `0x0C53E4` | rear_stuck_lean_verdict_rear_lean_test_volts_limit_2 | f32 | 0.3 | same | 0.3 or **it** > [A530] | `0x084CD4` rear_stuck_lean_verdict |
| `0x0C53E8` | rear_o2_test_coolant_limit_high | f32 | 70 | same | 0 or **it** > [6350] | `0x08054A` rear_o2_test_permit |
| `0x0C53EC` | rear_o2_test_coolant_limit_low | f32 | 0 | same | **it** or 70 > [6350] | `0x08054A` rear_o2_test_permit |
| `0x0C53F0` | p0137_verdict_airflow_limit | f32 | 10 | same | **it** > [63C4] | `0x0808C2` p0137_verdict |
| `0x0C53F4` | rear_heater_line_count_rear_heater_duty_for_line_limit_high | f32 | 75 | same | **it** > [A434] | `0x08232E` rear_heater_line_count |
| `0x0C53F8` | rear_heater_line_count_rear_heater_duty_for_line_limit_low | f32 | 25 | same | **it** > [A434] | `0x08232E` rear_heater_line_count |
| `0x0C53FC` | p0141_allowed_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x08204C` p0141_allowed |
| `0x0C5400` | p0141_allowed_front_o2_resistance_ohms_limit | f32 | 50 | same | [40C8] > **it** | `0x08204C` p0141_allowed |
| `0x0C5404` | p0141_allowed_front_heater_duty_out_limit | f32 | 75 | same | [5C28] > **it** | `0x08204C` p0141_allowed |
| `0x0C5408` | p0141_count_rear_o2_heater_duty_pct_limit | f32 | 30 | same | **it** > [8D7C] | `0x08209C` p0141_count |
| `0x0C540C` | idle_code_map_window_idle_code_map_highest_limit | f32 | 30 | same | **it** > \|[A34C] - [A348]\| | `0x07F08A` idle_code_map_window |
| `0x0C5410` | idle_code_conditions_coolant_limit_high | f32 | 70 | same | 20 or **it** > [6350] | `0x07F106` idle_code_conditions |
| `0x0C5414` | idle_code_conditions_coolant_limit_low | f32 | 20 | same | **it** or 70 > [6350] | `0x07F106` idle_code_conditions |
| `0x0C5418` | idle_code_conditions_front_o2_lambda_atm_comp_limit_low | f32 | 0.9 | same | **it** > [653C] | `0x07F106` idle_code_conditions |
| `0x0C541C` | idle_code_conditions_front_o2_lambda_atm_comp_limit_high | f32 | 1.1 | same | **it** > [653C] | `0x07F106` idle_code_conditions |
| `0x0C5420` | idle_code_conditions_throttle_limit | f32 | 0.38 | same | **it** > [62F8] | `0x07F106` idle_code_conditions |
| `0x0C5424` | idle_code_low_ok_rpm_limit | f32 | -100 | same | **it** > ([6624] - [895C]) | `0x07F32A` idle_code_low_ok |
| `0x0C5428` | idle_code_high_ok_rpm_limit | f32 | 200 | same | **it** > ([6624] - [895C]) | `0x07F36E` idle_code_high_ok |
| `0x0C542C` | p0128_drive_counts_coolant_limit | f32 | 200 | same | **it** > [6350] | `0x08EDAA` p0128_drive_counts_step |
| `0x0C5430` | p0128_start_temp_engine_off_seconds_keyon_limit | f32 | 28800 | same | **it** > [8EAC] | `0x08E58C` p0128_start_temp |
| `0x0C5434` | p0128_model_temp_rpm_limit | f32 | 500 | same | [6624] > **it** | `0x08E774` p0128_model_temp |
| `0x0C5438` | p0128_model_limit_modelled_coolant_raw_limit | f32 | 84 | same | [A8A8] > **it** | `0x08E84E` p0128_model_limit |
| `0x0C543C` | p0128_extra_start_time_p0128_extra_start_time_steps_value | f32 | 0 | same | [A8C8] = word(max((**it** + ([6354] - [30A0]) * 0), 0))<br>returns word(max((**it** + ([6354] - [30A0]) * 0), 0)) | `0x08E5D0` p0128_extra_start_time |
| `0x0C5440` | p0128_extra_start_time_p0128_extra_start_time_steps_factor | f32 | 0 | same | [A8C8] = word(max((0 + ([6354] - [30A0]) * **it**), 0))<br>returns word(max((0 + ([6354] - [30A0]) * **it**), 0)) | `0x08E5D0` p0128_extra_start_time |
| `0x0C5444` | p0128_model_heat_p0128_model_heat_slow_smoothing | f32 | 0.03 | same | [A8A4] = smooth([A8A0], [A8A4], **it**)<br>returns smooth([A8A0], [A8A4], **it**) | `0x08E694` p0128_model_heat |
| `0x0C5448` | p0128_model_limit_modelled_coolant_floor | f32 | 84 | same | [A8AC] = limit([A8A8], **it** to 90) | `0x08E84E` p0128_model_limit |
| `0x0C544C` | p0128_model_limit_modelled_coolant_ceiling | f32 | 90 | same | [A8AC] = limit([A8A8], 84 to **it**) | `0x08E84E` p0128_model_limit |
| `0x0C5450` | p0128_start_temp_coldest_temp_since_start_limit | f32 | 5 | same | ([682C] - [2234]) > **it** | `0x08E58C` p0128_start_temp |
| `0x0C5454` | p0128_model_heat_speed_limit | f32 | 2 | same | **it** > [65FC] | `0x08E694` p0128_model_heat |
| `0x0C5458` | p0128_model_limit_start_coolant_limit | f32 | 57 | same | **it** > [6354] | `0x08E84E` p0128_model_limit |
| `0x0C545C` | p0128_coolant_start_p0128_coolant_wanted_value | f32 | 86.1 | same | [A8B0] = **it** | `0x08E474` p0128_coolant_start |
| `0x0C5460` | p0128_verdict_early_speed_limit | f32 | 30 | same | **it** > [65FC] | `0x08EA56` p0128_verdict_early |
| `0x0C5464` | p0128_verdict_early_start_coolant_limit | f32 | 57 | same | **it** > [6354] | `0x08EA56` p0128_verdict_early |
| `0x0C5468` | p0128_verdict_early_p0128_outside_temp_limit | f32 | -7 | same | **it** > [30A0] | `0x08EA56` p0128_verdict_early |
| `0x0C546C` | maf_check_allowed_coolant_limit | f32 | 70 | same | **it** > [6350] | `0x06BC1A` maf_check_permission |
| `0x0C5470` | maf_check_counters_rpm_limit_1 | f32 | 2500 | same | **it** > [6624] | `0x06BC5C` maf_check_counters |
| `0x0C5474` | maf_check_counters_throttle_plate_angle_limit_high | f32 | 15 | same | **it** > [62DC] | `0x06BC5C` maf_check_counters |
| `0x0C5478` | maf_check_counters_manifold_pressure_limit_high | f32 | 400 | same | **it** > [620C] | `0x06BC5C` maf_check_counters |
| `0x0C547C` | maf_check_counters_rpm_limit_2 | f32 | 600 | same | **it** > [6624] | `0x06BC5C` maf_check_counters |
| `0x0C5480` | maf_check_counters_rpm_limit_3 | f32 | 900 | same | **it** > [6624] | `0x06BC5C` maf_check_counters |
| `0x0C5484` | maf_check_counters_throttle_plate_angle_limit_low | f32 | 4.1 | same | **it** > [62DC] | `0x06BC5C` maf_check_counters |
| `0x0C5488` | maf_check_counters_manifold_pressure_limit_low | f32 | 395 | same | **it** > [620C] | `0x06BC5C` maf_check_counters |
| `0x0C548C` | maf_check_counters_test_mode_rpm_limit_1 | f32 | 2500 | same | **it** > [6624] | `0x06BE98` maf_check_counters_test_mode |
| `0x0C5490` | maf_check_counters_test_mode_throttle_plate_angle_limit_high | f32 | 15 | same | **it** > [62DC] | `0x06BE98` maf_check_counters_test_mode |
| `0x0C5494` | maf_check_counters_test_mode_manifold_pressure_limit_high | f32 | 400 | same | **it** > [620C] | `0x06BE98` maf_check_counters_test_mode |
| `0x0C5498` | maf_check_counters_test_mode_rpm_limit_2 | f32 | 600 | same | **it** > [6624] | `0x06BE98` maf_check_counters_test_mode |
| `0x0C549C` | maf_check_counters_test_mode_rpm_limit_3 | f32 | 1500 | same | **it** > [6624] | `0x06BE98` maf_check_counters_test_mode |
| `0x0C54A0` | maf_check_counters_test_mode_throttle_plate_angle_limit_low | f32 | 2.75 | same | **it** > [62DC] | `0x06BE98` maf_check_counters_test_mode |
| `0x0C54A4` | maf_check_counters_test_mode_manifold_pressure_limit_low | f32 | 350 | same | **it** > [620C] | `0x06BE98` maf_check_counters_test_mode |
| `0x0C54B0` | tumble_position_codes_allowed_coolant_limit | f32 | -30 | same | **it** > [6350] | `0x08DE94` tumble_position_codes_allowed |
| `0x0C54B4` | tumble_position_codes_allowed_coldest_temp_since_start_limit | f32 | -30 | same | **it** > [682C] | `0x08DE94` tumble_position_codes_allowed |
| `0x0C54B8` | cam_track_mon_enable_steady_coolant_limit | f32 | 60 | same | [6350] > **it** | `0x090966` cam_track_mon_enable_steady |
| `0x0C54BC` | cam_track_mon_enable_steady_rpm_limit | f32 | 1300 | same | **it** > [6624] | `0x090966` cam_track_mon_enable_steady |
| `0x0C54C0` | cam_track_mon_enable_steady_cam_1_target_change_limit | f32 | 1.07 | same | **it** > \|[AC08] - 0\|<br>**it** > \|[AC24] - 0\| | `0x090966` cam_track_mon_enable_steady |
| `0x0C54C4` | cam_track_mon_arm_cam_track_ch0_target_sum_limit | f32 | 8000 | same | **it** > [AC0C]<br>**it** > [AC28] | `0x090A2C` cam_track_mon_arm |
| `0x0C54C8` | cam_track_mon_single_error_test_limit_3 | f32 | 27 | same | **it** > ? | `0x090B38` cam_track_mon_single_error_test |
| `0x0C54CC` | cam_track_mon_single_error_test_limit_4 | f32 | -100 | same | **it** > ? | `0x090B38` cam_track_mon_single_error_test |
| `0x0C54D0` | cam_track_mon_single_error_test_limit_5 | f32 | 100 | same | ? > **it** | `0x090B38` cam_track_mon_single_error_test |
| `0x0C54D4` | cam_track_mon_mean_error_test_limit | f32 | 0 | same | ? > **it** | `0x090BE0` cam_track_mon_mean_error_test |
| `0x0C54D8` | cam_track_mon_limits_cam_track_ch0_upper_limit_value_high | f32 | 5300 | same | [AC10] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C54DC` | cam_track_mon_limits_cam_track_ch0_lower_limit_value_low | f32 | -5300 | same | [AC14] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C54E0` | cam_track_mon_limits_cam_track_ch1_upper_limit_value_high | f32 | 5300 | same | [AC2C] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C54E4` | cam_track_mon_limits_cam_track_ch1_lower_limit_value_low | f32 | -5300 | same | [AC30] = **it** or -3000 | `0x090E2A` cam_track_mon_limits |
| `0x0C54E8` | cam_track_mon_limits_cam_track_ch0_upper_limit_value_low | f32 | 3000 | same | [AC10] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C54EC` | cam_track_mon_limits_cam_track_ch0_lower_limit_value_high | f32 | -3000 | same | [AC14] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C54F0` | cam_track_mon_limits_cam_track_ch1_upper_limit_value_low | f32 | 3000 | same | [AC2C] = **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C54F4` | cam_track_mon_limits_cam_track_ch1_lower_limit_value_high | f32 | -3000 | same | [AC30] = -5300 or **it** | `0x090E2A` cam_track_mon_limits |
| `0x0C54F8` | cam_mon_target_change_rpm_limit | f32 | 500 | same | **it** > [6624] | `0x091128` cam_mon_target_change |
| `0x0C54FC` | cam_rest_angle_corrected_smoothing | f32 | 0.5 | same | [965C] = smooth([9658], [965C], **it**)<br>returns smooth([9658], [965C], **it**) | `0x06E876` cam_rest_angle_corrected |
| `0x0C5500` | cam_rest_mon_enable_rpm_limit_low | f32 | 600 | same | **it** > [6624] | `0x06E8E0` cam_rest_mon_enable |
| `0x0C5504` | cam_rest_mon_enable_rpm_limit_high | f32 | 1000 | same | **it** > [6624] | `0x06E8E0` cam_rest_mon_enable |
| `0x0C5508` | cam_rest_mon_cam_still_limit_low | f32 | 1 | same | **it** > ? | `0x06EA58` cam_rest_mon_cam_still |
| `0x0C550C` | cam_rest_mon_cam_still_coolant_limit_low | f32 | 60 | same | **it** > [6350] | `0x06EA58` cam_rest_mon_cam_still |
| `0x0C5510` | cam_rest_mon_cam_still_coolant_limit_high | f32 | 70 | same | **it** > [6350] | `0x06EA58` cam_rest_mon_cam_still |
| `0x0C5514` | cam_rest_mon_vs_learned_limit_low | f32 | 8.5 | same | \|[965C] - ([24E8] * 0.00274658 + 0)\| > **it** | `0x06EBBE` cam_rest_mon_vs_learned |
| `0x0C5518` | cam_rest_mon_window_limit_3 | f32 | 17 | same | **it** > ? | `0x06EC64` cam_rest_mon_window |
| `0x0C551C` | cam_rest_mon_window_limit_4 | f32 | 55 | same | ? > **it** | `0x06EC64` cam_rest_mon_window |
| `0x0C5528` | cam_rest_angle_learn_limit_2 | f32 | 2 | same | **it** > \|[9660] - [9664]\|<br>**it** > \|[9670] - [9674]\| | `0x06EDC6` cam_rest_angle_learn |
| `0x0C552C` | cam_rest_angle_learn_limit_3 | f32 | 100 | same | **it** > \|[9650] - [9654]\| | `0x06EDC6` cam_rest_angle_learn |
| `0x0C5530` | fuel_pump_relay_p0230_fuel_level_avg_limit_high | f32 | 10 | same | 2.5 or **it** > [637C] | `0x0718C8` fuel_pump_relay_p0230 |
| `0x0C5534` | fuel_pump_relay_p0230_fuel_level_avg_limit_low | f32 | 2.5 | same | **it** or 10 > [637C] | `0x0718C8` fuel_pump_relay_p0230 |
| `0x0C5538` | crankcase_line_p04db_battery_limit | f32 | 10.9 | same | **it** > [4130] | `0x06CC48` crankcase_line_p04db |
| `0x0C5540` | neutral_code_trips_speed_limit_1 | f32 | 64 | same | **it** > [65FC] | `0x080232` neutral_code_trips |
| `0x0C5544` | neutral_code_trips_rpm_limit_1 | f32 | 600 | same | **it** > [6624] | `0x080232` neutral_code_trips |
| `0x0C5548` | neutral_code_trips_rpm_limit_2 | f32 | 900 | same | [6624] > **it** | `0x080232` neutral_code_trips |
| `0x0C554C` | neutral_code_trips_rpm_limit_3 | f32 | 1600 | same | **it** > [6624] | `0x080232` neutral_code_trips |
| `0x0C5550` | neutral_code_trips_rpm_limit_4 | f32 | 2550 | same | [6624] > **it** | `0x080232` neutral_code_trips |
| `0x0C5554` | neutral_code_trips_speed_limit_2 | f32 | 0 | same | [65FC] > **it** | `0x080232` neutral_code_trips |
| `0x0C5560` | neutral_code_trips_speed_limit_3 | f32 | 64 | same | **it** > [65FC] | `0x080232` neutral_code_trips |
| `0x0C5564` | neutral_code_trips_rpm_limit_5 | f32 | 1600 | same | **it** > [6624] | `0x080232` neutral_code_trips |
| `0x0C5568` | neutral_code_trips_rpm_limit_6 | f32 | 2550 | same | [6624] > **it** | `0x080232` neutral_code_trips |
| `0x0C556C` | p2431_allowed_rpm_limit | f32 | 300 | same | **it** > [6624] | `0x0860B2` p2431_allowed |
| `0x0C5570` | p2431_allowed_speed_limit | f32 | 1 | same | **it** > [65FC] | `0x0860B2` p2431_allowed |
| `0x0C5574` | p2431_verdict_sai_pressure_slow_limit | f32 | 200 | same | **it** > \|[655C] - [42FC]\| | `0x08614E` p2431_verdict |
| `0x0C5578` | p2431_verdict_p2431_pressure_at_key_on_limit | f32 | 9.99 | same | **it** > \|[A584] - [42FC]\| | `0x08614E` p2431_verdict |
| `0x0C557C` | air_pump_time_counters_airflow_half_lag_32ms_limit_low | f32 | 25 | same | [63CC] > **it** | `0x089124` air_pump_time_counters |
| `0x0C5580` | air_pump_time_counters_airflow_half_lag_32ms_limit_high | f32 | 40 | same | [63CC] > **it** | `0x089124` air_pump_time_counters |
| `0x0C5584` | air_pump_time_counters_battery_voltage_lag_limit | f32 | 15 | same | [63B0] > **it** | `0x089124` air_pump_time_counters |
| `0x0C5588` | air_line_volts_lag_air_line_volts_smoothed_smoothing | f32 | 0.5 | same | [A5F0] = smooth([A5EC], [A5F0], **it**)<br>returns smooth([A5EC], [A5F0], **it**) | `0x089268` air_line_volts_lag |
| `0x0C558C` | air_pump_test_allowed_coldest_temp_since_start_limit | f32 | 4.4 | same | **it** > [682C] | `0x089286` air_pump_test_permission_by_codes |
| `0x0C5590` | air_pump_test_allowed_battery_limit_1 | f32 | 10.9 | same | **it** > [4130] | `0x089286` air_pump_test_permission_by_codes |
| `0x0C5594` | air_pump_test_allowed_outside_pressure_limit | f32 | 563 | same | **it** > [6898] | `0x089286` air_pump_test_permission_by_codes |
| `0x0C5598` | air_pump_test_allowed_battery_limit_2 | f32 | 7 | same | **it** > [4130] | `0x089286` air_pump_test_permission_by_codes |
| `0x0C559C` | p0410_pressure_rise_airflow_limit | f32 | 2 | same | **it** > [63C4] | `0x08942E` p0410_pressure_rise |
| `0x0C55A0` | p0410_pressure_rise_air_pump_pressure_rise_now_limit | f32 | 7 | same | **it** > [A5F8]<br>[A600] = **it** | `0x08942E` p0410_pressure_rise |
| `0x0C55A4` | air_pump_condition_a_airflow_limit_low | f32 | 2 | same | [63C4] > **it** | `0x089678` air_pump_condition_a |
| `0x0C55A8` | air_pump_condition_a_airflow_limit_high | f32 | 25 | same | **it** > [63C4] | `0x089678` air_pump_condition_a |
| `0x0C55AC` | air_pump_condition_a_rpm_limit | f32 | 4000 | same | **it** > [6624] | `0x089678` air_pump_condition_a |
| `0x0C55B0` | air_pump_ready_state_1_load_limit | f32 | 0.2 | same | **it** > [63F8] | `0x089830` air_pump_ready_state_1 |
| `0x0C55B4` | air_pump_ready_state_1_throttle_plate_angle_limit | f32 | 0 | same | **it** > [62DC] | `0x089830` air_pump_ready_state_1 |
| `0x0C55B8` | air_pulse_valve_2_judge_airflow_limit | f32 | 30 | same | [63C4] > **it** | `0x089D28` air_pulse_valve_2_judge |
| `0x0C55BC` | air_flow_estimate_air_both_shut_volts_margin | f32 | 5.5 | same | near(([A6A8] - **it**), 0, +-0.000305176) = 0<br>[A6C8] = ([A5F4] + ([A6A4] - [A5F4]) * (([A698] - **it**) / ([A6A8] - **it**)))<br>[A6C8] = ([A5F4] + ([A6A4] - [A5F4]) * (([A6C0] - **it**) / ([A6A8] - **it**))) | `0x08ADF6` air_flow_estimate |
| `0x0C55C0` | air_flow_estimate_air_flow_valve_1_shut_floor | f32 | 4 | same | [A6CC] = limit([A7AC], **it** to 999)<br>[A6D0] = limit([A7B0], **it** to 999) | `0x08ADF6` air_flow_estimate |
| `0x0C55C4` | air_flow_estimate_air_flow_valve_1_shut_ceiling | f32 | 999 | same | [A6CC] = limit([A7AC], 4 to **it**)<br>[A6D0] = limit([A7B0], 4 to **it**) | `0x08ADF6` air_flow_estimate |
| `0x0C55C8` | p0411_air_flow_air_both_shut_volts_limit | f32 | 4 | same | ([A6A8] - [A698]) > **it**<br>([A6A8] - [A6C0]) > **it** | `0x08B11E` p0411_air_flow |
| `0x0C55CC` | air_pump_service_allowed_battery_limit | f32 | 5 | same | **it** > [4130] | `0x08B400` air_pump_service_allowed |
| `0x0C55D0` | air_pump_service_allowed_rpm_limit | f32 | 500 | same | **it** > [6624] | `0x08B400` air_pump_service_allowed |
| `0x0C55D4` | air_pressure_rise_lag_air_pressure_rise_smoothed_smoothing | f32 | 0.2 | same | [A6E8] = smooth([6574], [A6E8], **it**)<br>returns smooth([6574], [A6E8], **it**) | `0x08B58C` air_pressure_rise_lag |
| `0x0C55D8` | air_service_test_steps_airflow_limit_low | f32 | 1 | same | **it** > [63C4] | `0x08B5AA` air_service_test_steps |
| `0x0C55DC` | air_service_test_steps_airflow_limit_high | f32 | 25 | same | **it** > [63C4] | `0x08B5AA` air_service_test_steps |
| `0x0C55E0` | air_service_test_steps_load_cell_delta_limit | f32 | 0.1 | same | **it** > \|[63FC] - 0\| | `0x08B5AA` air_service_test_steps |
| `0x0C55E4` | air_service_test_steps_speed_limit | f32 | 2 | same | [65FC] > **it** | `0x08B5AA` air_service_test_steps |
| `0x0C55E8` | air_service_test_steps_air_service_step_1_rise_margin | f32 | 6 | same | ([A6F0] + **it**) > [A6E8]<br>[A704] = ([A6F0] + **it**) | `0x08B5AA` air_service_test_steps |
| `0x0C55EC` | air_service_test_judge_air_service_step_2_rise_margin | f32 | 6 | same | ([A6F4] + **it**) > [A6E8]<br>[A710] = ([A6F4] + **it**) | `0x08B8BE` air_service_test_judge |
| `0x0C55F0` | air_valve_test_allowed_rpm_limit_low | f32 | 500 | same | **it** > [6624] | `0x06D95C` air_valve_test_allowed |
| `0x0C55F4` | air_valve_test_allowed_rpm_limit_high | f32 | 10000 | same | [6624] > **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C55F8` | air_valve_test_allowed_airflow_limit_low | f32 | 2 | same | [63C4] > **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C55FC` | air_valve_test_allowed_airflow_limit_high | f32 | 400 | same | [63C4] > **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C5600` | air_valve_test_allowed_load_limit | f32 | 0 | same | [63F8] > **it** | `0x06D95C` air_valve_test_allowed |
| `0x0C5604` | air_pressure_moved_200_air_pressure_reference_limit | f32 | 200 | same | **it** > \|[9618] - [961C]\| | `0x06DBC6` air_pressure_moved_200 |
| `0x0C5608` | air_valve_window_judge_pump_line_volt_max_limit | f32 | 0.05 | same | ([95F4] - [95F8]) > **it**<br>word(**it**) | `0x06DC40` air_valve_window_judge<br>`0x06DD20` air_valve_p1410_result |
| `0x0C560C` | air_valve_window_judge_air_pressure_change_sum_limit | f32 | 5 | same | [95F0] > **it**<br>word(**it**) | `0x06DC40` air_valve_window_judge<br>`0x06DD20` air_valve_p1410_result |
| `0x0C5610` | air_pump_test_allowed_battery_limit_3 | f32 | 7 | same | **it** > [4130] | `0x06DE44` air_pump_test_permission |
| `0x0C5614` | air_pump_p2444_running_air_pump_line_pressure_margin | f32 | 50 | same | [6570] > ([95FC] + **it**) | `0x06DEB2` air_pump_p2444_running |
| `0x0C5618` | air_pump_p2444_service_mode_air_pump_line_pressure_limit | f32 | 850 | same | [6570] > **it** | `0x06E0D4` air_pump_p2444_service_mode |
| `0x0C5664` | p0441_passive_allowed_fn_out_limit | f32 | 0.2 | same | **it** > [7D68] | `0x0853FE` p0441_passive_allowed |
| `0x0C5668` | p0441_passive_test_vapour_flow_gps_limit_low | f32 | 0 | same | [69F4] > **it** | `0x085500` p0441_passive_test |
| `0x0C566C` | p0441_passive_test_vapour_valve_share_limit_low | f32 | 0 | same | [69F0] > **it** | `0x085500` p0441_passive_test |
| `0x0C5670` | p0441_passive_test_vapour_flow_gps_limit_high | f32 | 0.6 | same | **it** > [69F4] | `0x085500` p0441_passive_test |
| `0x0C5674` | p0441_passive_test_vapour_valve_share_limit_high | f32 | 0.35 | same | **it** > [69F0] | `0x085500` p0441_passive_test |
| `0x0C5678` | p0441_passive_test_outside_pressure_limit | f32 | 100 | same | **it** > ([6898] - [620C]) | `0x085500` p0441_passive_test |
| `0x0C567C` | p0441_active_allowed_manifold_pressure_mean_limit | f32 | 100 | same | [61FC] > **it** | `0x08578C` p0441_active_allowed |
| `0x0C5680` | p0441_active_allowed_rpm_limit_low | f32 | 1050 | same | **it** > [6624] | `0x08578C` p0441_active_allowed |
| `0x0C5684` | p0441_active_allowed_rpm_limit_high | f32 | 10000 | same | **it** > [6624] | `0x08578C` p0441_active_allowed |
| `0x0C5688` | p0441_active_allowed_outside_pressure_limit | f32 | 100 | same | **it** > ([6898] - [61FC]) | `0x08578C` p0441_active_allowed |
| `0x0C568C` | p0441_active_allowed_speed_limit_low | f32 | 30 | same | **it** > [65FC] | `0x08578C` p0441_active_allowed |
| `0x0C5690` | p0441_active_allowed_speed_limit_high | f32 | 72 | same | **it** > [65FC] | `0x08578C` p0441_active_allowed |
| `0x0C5694` | p0441_active_allowed_front_o2_lambda_atm_comp_limit_low | f32 | 0.76 | same | [653C] > **it** | `0x08578C` p0441_active_allowed |
| `0x0C5698` | p0441_active_allowed_front_o2_lambda_atm_comp_limit_high | f32 | 1.25 | same | **it** > [653C] | `0x08578C` p0441_active_allowed |
| `0x0C569C` | p0441_active_allowed_afc_correction_limit | f32 | 0.9 | same | [76D4] > **it** | `0x08578C` p0441_active_allowed |
| `0x0C56A0` | p0441_active_allowed_vapour_fuel_taken_out_limit | f32 | 10 | same | **it** > [7A44] | `0x08578C` p0441_active_allowed |
| `0x0C56A4` | p0441_active_allowed_fn_out_limit | f32 | 0.2 | same | **it** > [7D68] | `0x08578C` p0441_active_allowed |
| `0x0C56A8` | p0441_active_allowed_coldest_temp_since_start_limit | f32 | -25 | same | [682C] > **it** | `0x08578C` p0441_active_allowed |
| `0x0C56AC` | p0441_active_test_p0441_shut_mean_pressure_limit | f32 | 5 | same | **it** > ([A548] - [7E68])<br>32767 > ((**it** * 133.322) / 0.25)<br>((**it** * 133.322) / 0.25) > -32768 | `0x085A10` p0441_active_test |
| `0x0C56B0` | p0441_active_test_p0441_valve_step_up | f32 | 0.0128 | same | [A544] = min(([A544] + **it**), 1) | `0x085A10` p0441_active_test |
| `0x0C56C4` | leak_test_key_off_battery_limit | f32 | 10.9 | same | **it** > [4130] | `0x0914B6` leak_test_key_off_check |
| `0x0C56C8` | leak_test_key_off_fuel_level_avg_margin | f32 | 100 | same | (**it** + -2) > [637C]<br>**it** > [637C] | `0x0914B6` leak_test_key_off_check |
| `0x0C56CC` | leak_test_allowed_leak_test_coldest_margin_low | f32 | 4.4 | same | (**it** + -2.5) > [ACC0]<br>**it** > [ACC0] | `0x09155E` leak_test_allowed |
| `0x0C56D0` | leak_test_allowed_leak_test_coldest_margin_high | f32 | 45 | same | (**it** + -2.5) > [ACC0]<br>**it** > [ACC0] | `0x09155E` leak_test_allowed |
| `0x0C56D4` | leak_test_allowed_vapour_step_kept_second_limit | f32 | 0.2 | same | **it** > [31E0] | `0x09155E` leak_test_allowed |
| `0x0C56D8` | leak_test_pressure_steps_leak_pressure_smoothed_smoothing | f32 | 1 | same | [AC70] = smooth(([7E68] - [AC7C]), [AC70], **it**)<br>[AC74] = min(smooth(([7E68] - [AC7C]), [AC70], **it**), [AC74])<br>[AC78] = max(smooth(([7E68] - [AC7C]), [AC70], **it**), [AC78]) | `0x091896` leak_test_pressure_steps |
| `0x0C56DC` | leak_test_steps_leak_test_zero_limit_low | f32 | 563 | same | **it** > [AC7C]<br>**it** > ?<br>**it** > [6898] | `0x091AA4` leak_test_steps<br>`0x0A8482` cold_or_high_seen_fbe |
| `0x0C56E0` | leak_test_steps_leak_test_zero_limit_high | f32 | 825 | same | **it** > [AC7C]<br>**it** > ? | `0x091AA4` leak_test_steps |
| `0x0C56E4` | leak_test_steps_limit_14 | f32 | -1.68 | same | ? > **it**<br>32767 > ((**it** * 133.322) / 0.25)<br>((**it** * 133.322) / 0.25) > -32768 | `0x091AA4` leak_test_steps |
| `0x0C56E8` | leak_test_steps_limit_15 | f32 | 1500 | same | ? > **it** | `0x091AA4` leak_test_steps |
| `0x0C56EC` | leak_test_steps_leak_pressure_highest_limit_1 | f32 | 2.355 | same | \|[AC78] - [AC74]\| > **it**<br>32767 > ((**it** * 133.322) / 0.25)<br>((**it** * 133.322) / 0.25) > -32768 | `0x091AA4` leak_test_steps |
| `0x0C56F0` | leak_test_steps_limit_16 | f32 | -1500 | same | **it** > ? | `0x091AA4` leak_test_steps |
| `0x0C56F4` | leak_test_steps_limit_17 | f32 | 1.68 | same | **it** > ?<br>32767 > ((**it** * 133.322) / 0.25)<br>((**it** * 133.322) / 0.25) > -32768 | `0x091AA4` leak_test_steps |
| `0x0C56F8` | leak_test_steps_limit_18 | f32 | 1500 | same | **it** > ? | `0x091AA4` leak_test_steps |
| `0x0C56FC` | leak_test_steps_limit_19 | f32 | -37.298 | same | ? > **it** | `0x091AA4` leak_test_steps |
| `0x0C5700` | leak_test_steps_limit_20 | f32 | -5 | same | **it** > ? | `0x091AA4` leak_test_steps |
| `0x0C5704` | leak_test_steps_limit_21 | f32 | 1500 | same | **it** > ? | `0x091AA4` leak_test_steps |
| `0x0C5708` | leak_test_steps_leak_tank_pressure_lowest_limit | f32 | 1500 | same | **it** > \|? - [AC94]\| | `0x091AA4` leak_test_steps |
| `0x0C570C` | leak_test_steps_limit_22 | f32 | 1500 | same | \|? - ?\| > **it** | `0x091AA4` leak_test_steps |
| `0x0C5710` | leak_test_steps_limit_23 | f32 | 1500 | same | **it** > ? | `0x091AA4` leak_test_steps |
| `0x0C5714` | leak_test_steps_limit_24 | f32 | 1500 | same | ? > **it** | `0x091AA4` leak_test_steps |
| `0x0C5718` | leak_test_steps_limit_25 | f32 | 1500 | same | ? > **it** | `0x091AA4` leak_test_steps |
| `0x0C571C` | leak_test_steps_leak_pressure_highest_limit_2 | f32 | 2.355 | same | \|[AC78] - [AC74]\| > **it**<br>32767 > ((**it** * 133.322) / 0.25)<br>((**it** * 133.322) / 0.25) > -32768 | `0x091AA4` leak_test_steps |
| `0x0C5720` | leak_test_steps_limit_26 | f32 | 7.058 | same | \|? - ?\| > **it**<br>32767 > ((**it** * 133.322) / 0.25)<br>((**it** * 133.322) / 0.25) > -32768 | `0x091AA4` leak_test_steps |
| `0x0C5724` | leak_test_steps_limit_27 | f32 | 1500 | same | **it** > \|? - ?\| | `0x091AA4` leak_test_steps |
| `0x0C5728` | leak_test_large_limit_leak_limit_any_step_down | f32 | 0 | same | [ACA0] = ([AC84] - **it**) or (? - **it**)<br>[ACA4] = ((([AC84] - **it**) * 0.377) - -0.341) | `0x09438E` leak_test_large_limit_calc |
| `0x0C572C` | leak_test_large_limit_leak_test_small_large_line_factor | f32 | 0.377 | same | [ACA4] = ((([AC84] - 0) * **it**) - -0.341) | `0x09438E` leak_test_large_limit_calc |
| `0x0C5730` | leak_test_large_limit_leak_test_small_large_line_step_down | f32 | -0.341 | same | [ACA4] = ((([AC84] - 0) * 0.377) - **it**) | `0x09438E` leak_test_large_limit_calc |
| `0x0C5734` | scan_leak_test_allowed_fuel_level_avg_limit | f32 | 20 | same | **it** > [637C] | `0x094542` scan_leak_test_allowed |
| `0x0C5738` | scan_leak_test_allowed_rpm_limit | f32 | 2000 | same | **it** > [6624] | `0x094542` scan_leak_test_allowed |
| `0x0C573C` | scan_leak_test_allowed_outside_pressure_limit | f32 | 200 | same | **it** > ([6898] - [61FC]) | `0x094542` scan_leak_test_allowed |
| `0x0C5740` | scan_leak_test_allowed_speed_limit | f32 | 100 | same | **it** > [65FC] | `0x094542` scan_leak_test_allowed |
| `0x0C5744` | scan_leak_test_range_leak_test_zero_limit_low | f32 | 563 | same | **it** > [AC7C] | `0x0948A0` scan_leak_test_range |
| `0x0C5748` | scan_leak_test_range_leak_test_zero_limit_high | f32 | 825 | same | [AC7C] > **it** | `0x0948A0` scan_leak_test_range |
| `0x0C574C` | scan_leak_test_reference_range_limit_low | f32 | -32.19 | same | **it** > [ACA8] | `0x0949BE` scan_leak_test_reference_range |
| `0x0C5750` | scan_leak_test_reference_range_limit_high | f32 | -9.465 | same | [ACA8] > **it** | `0x0949BE` scan_leak_test_reference_range |
| `0x0C5754` | scan_leak_test_valve_leak_pressure_highest_limit | f32 | 2.355 | same | \|[AC78] - [AC74]\| > **it** | `0x0949EC` scan_leak_test_valve |
| `0x0C5758` | scan_leak_test_valve_leak_test_pressure_limit | f32 | -37.298 | same | **it** > [AC6C] | `0x0949EC` scan_leak_test_valve |
| `0x0C575C` | scan_leak_test_pull_leak_test_pressure_limit | f32 | -5 | same | [AC6C] > **it** | `0x094A80` scan_leak_test_pull |
| `0x0C5760` | scan_leak_test_purge_leak_test_pressure_limit | f32 | -5 | same | ([AC6C] - [ACB4]) > **it**<br>[ACBC] = max(([AC6C] - ([ACB4] + **it**)), -62.5)<br>returns max(([AC6C] - ([ACB4] + **it**)), -62.5) | `0x094AC4` scan_leak_test_purge<br>`0x094BFC` scan_leak_test_large_check |
| `0x0C5764` | scan_leak_test_purge_leak_test_purge_share_step_up | f32 | 1 | same | [ACAC] = min(([ACAC] + **it**), 1) | `0x094AC4` scan_leak_test_purge |
| `0x0C5768` | scan_leak_test_large_leak_test_large_limit | f32 | 1500 | same | [ACBC] > **it** | `0x094BFC` scan_leak_test_large_check |
| `0x0C576C` | p0451_allowed_engine_off_seconds_keyon_limit_1 | f32 | 18000 | same | **it** > [8EAC] | `0x06F8C4` p0451_allowed |
| `0x0C5770` | p0451_allowed_engine_off_seconds_keyon_limit_2 | f32 | 19500 | same | [8EAC] > **it** | `0x06F8C4` p0451_allowed |
| `0x0C5774` | p0451_allowed_engine_off_seconds_keyon_limit_3 | f32 | 60 | same | **it** > [8EAC] | `0x06F8C4` p0451_allowed |
| `0x0C5778` | dtc_P0451_compare_tank_pressure_test_value_limit | f32 | 49 | same | **it** > \|[7E64] - [96F0]\| | `0x06FA10` dtc_P0451_compare |
| `0x0C577C` | tank_pressure_steady_gate_test_pressure_limit | f32 | 5 | same | \|[7E68] - [96BC]\| > **it** | `0x06F5C2` tank_pressure_steady_gate |
| `0x0C5964` | misfire_signal_misfire_rpm_limit_2 | f32 | 850 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5968` | misfire_signal_misfire_rpm_limit_3 | f32 | 1250 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C596C` | misfire_signal_misfire_rpm_limit_4 | f32 | 1750 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5970` | misfire_signal_misfire_rpm_limit_5 | f32 | 2250 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5974` | misfire_signal_misfire_rpm_limit_6 | f32 | 2750 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5978` | misfire_signal_misfire_rpm_limit_7 | f32 | 3250 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C597C` | misfire_signal_misfire_rpm_limit_8 | f32 | 3750 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5980` | misfire_signal_misfire_rpm_limit_9 | f32 | 4250 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5984` | misfire_signal_misfire_rpm_limit_10 | f32 | 4750 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5988` | misfire_signal_misfire_rpm_limit_11 | f32 | 5250 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C598C` | misfire_signal_misfire_rpm_limit_12 | f32 | 5750 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C5990` | misfire_signal_misfire_rpm_limit_13 | f32 | 6250 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F1C` | misfire_signal_misfire_rpm_limit_14 | f32 | 700 | same | **it** > [A198]<br>0 or **it** > [A198]<br>near((1000 - **it**), 0, +-0.195312) = 0 | `0x0764EE` misfire_signal_writer |
| `0x0C6F20` | misfire_signal_misfire_rpm_limit_15 | f32 | 1000 | same | **it** > [A198]<br>near((**it** - 700), 0, +-0.195312) = 0 | `0x0764EE` misfire_signal_writer |
| `0x0C6F24` | misfire_signal_misfire_rpm_limit_16 | f32 | 1500 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F28` | misfire_signal_misfire_rpm_limit_17 | f32 | 2000 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F2C` | misfire_signal_misfire_rpm_limit_18 | f32 | 2500 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F30` | misfire_signal_misfire_rpm_limit_19 | f32 | 3000 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F34` | misfire_signal_misfire_rpm_limit_20 | f32 | 3500 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F38` | misfire_signal_misfire_rpm_limit_21 | f32 | 4000 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F3C` | misfire_signal_misfire_rpm_limit_22 | f32 | 4500 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F40` | misfire_signal_misfire_rpm_limit_23 | f32 | 5000 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F44` | misfire_signal_misfire_rpm_limit_24 | f32 | 5500 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F48` | misfire_signal_misfire_rpm_limit_25 | f32 | 6000 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0C6F4C` | misfire_signal_misfire_rpm_limit_26 | f32 | 6500 | same | **it** > [A198] | `0x0764EE` misfire_signal_writer |
| `0x0CBBE6` | learned_fuel_gate_afl_vote_passes_limit | u8 | 78 | same | [97C8] >= **it** | `0x071B58` lean_rich_judge_allowed |
| `0x0CBF28` | afc_lo_bound_value_low | f32 | 0.75 | same | [76D4] > max([A3B8], **it**)<br>[76D4] > max(table 0AC4D4, **it**) | `0x08054A` rear_o2_test_permit<br>`0x080E92` p0140_permit_a |
| `0x0CC020` | afl_learn_intake_air_max | f32 | 70 | same | **it** > [6364] | `0x0724C8` vapour_pause_on_trim |
| `0x0D61D4` | throttle_test_windows_ecu_test_limit_1 | u16 | 38 | same | **it** > 1<br>[8C9C] >= (**it** + -1) or 0<br>[8C9C] = (**it** + -1) or 0 | `0x082882` throttle_open_spring_test_start |
| `0x0D61D6` | throttle_test_windows_ecu_test_limit_2 | u16 | 50 | same | [8C9C] >= **it**<br>**it** > 1<br>[8C9C] = (**it** + -1) or 0 | `0x082882` throttle_open_spring_test_start<br>`0x082974` throttle_open_spring_test_result |
| `0x0D61D8` | ecu_test_step_count_limit_2 | u16 | 225 | same | **it** > 1<br>[8C9C] >= (**it** + -1) or 0<br>[8C9C] = (**it** + -1) or 0 | `0x087F7A` throttle_return_spring_test_start |
| `0x0D61DA` | ecu_test_step_count_limit_3 | u16 | 425 | same | [8C9C] >= **it**<br>**it** > 1<br>[8C9C] = (**it** + -1) or 0 | `0x087F7A` throttle_return_spring_test_start<br>`0x08804A` throttle_return_spring_test_result |
| `0x0D61F4` | self_test_first_look_end_self_test_first_look_passes_limit | u16 | 1250 | same | [9728] >= **it** | `0x070006` self_test_first_look_end |
| `0x0D61F6` | throttle_motor_supply_limit | u16 | 625 | same | [974C] >= **it** | `0x070188` throttle_motor_supply_check |
| `0x0D61F8` | throttle_motor_supply_throttle_motor_supply_stays_limit | u16 | 625 | same | [974E] >= **it** | `0x070188` throttle_motor_supply_check |
| `0x0D6380` | throttle_keyoff_phases_battery_voltage_lag_limit_2 | f32 | 6 | same | **it** > [6598] | `0x070188` throttle_motor_supply_check |
| `0x0D6384` | throttle_keyoff_phases_battery_voltage_lag_limit_3 | f32 | 6.2 | same | **it** > [6598] | `0x070188` throttle_motor_supply_check |
| `0x0D64B8` | idle_feedback_enable_idle_speed_target_final_margin | f32 | 700 | same | ([895C] + **it**) > [6624] | `0x07F460` idle_code_high_count |
| `0x0D870C` | rear_o2_heater_duty_rpm_limit | f32 | 8000 | same | **it** > [6624] | `0x0822DE` rear_heater_codes_allowed |
| `0x0D88A0` | monitor_gate_holdoff_load_value | u8 | 63 | same | [AE10] = **it** | `0x09EB58` monitor_gate_holdoff_load |
| `0x0D88AF` | scan_load_percent_limit | u8 | 90 | same | **it** = 90<br>returns **it** or byte((min(([63B4] / ((([6898] / 760) * [AFB8]) * [AFB0])), 1) * 100)) | `0x0A8604` scan_load_percent |
| `0x0D88E6` | service_lamp_blink_flag_service_lamp_heater_passes_limit | u16 | 156 | same | [AF4E] >= **it**<br>[AE06] > **it** | `0x0A62E0` service_lamp_blink_flag |
| `0x0D88E8` | service_lamp_blink_flag_service_lamp_fast_passes_limit | u16 | 156 | same | [AE06] > **it** | `0x0A62E0` service_lamp_blink_flag |
| `0x0D88EA` | engine_lamp_flicker_engine_lamp_passes_left_value | u16 | 3 | same | [AD48] = **it** | `0x09E0B8` engine_lamp_flicker |
| `0x0D88EC` | lamp_pattern_blink_setting_engine_lamp_passes_left_value | u16 | 2 | same | [AD48] = **it** | `0x09E054` lamp_pattern_blink_setting |
| `0x0D88EE` | scan_fuel_level_scan_fuel_level_passes_limit | u16 | 55 | same | [AFE8] >= **it** | `0x0A8A88` scan_fuel_level |
| `0x0D88F0` | scan_front_o2_volts_scan_front_sensor_volts_step_up | f32 | 1.38 | same | [AFE0] = (2.2 + **it** * [40E0]) | `0x0A8A42` scan_front_o2_volts |
| `0x0D88F4` | scan_front_o2_volts_scan_front_sensor_volts_value | f32 | 2.2 | same | [AFE0] = (**it** + 1.38 * [40E0]) | `0x0A8A42` scan_front_o2_volts |
| `0x0D88F8` | low_altitude_gate_outside_pressure_limit | f32 | 563 | same | **it** > [6898] | `0x0A6096` low_altitude_gate_update |
| `0x0D88FC` | lean_code_set_p0171_fuel_level_avg_limit | f32 | 9.6 | same | **it** > [637C] | `0x07200C` lean_code_set_p0171 |
| `0x0D8900` | not_cold_gate_coldest_temp_since_start_limit | f32 | -7 | same | **it** > [682C] | `0x0A60DE` not_cold_gate_update |
| `0x0D8904` | scan_fuel_level_scan_id_2f_fuel_level_divisor | f32 | 64 | same | [AF8D] = byte((min(([637C] / **it**), 1) * 100)) | `0x0A8A88` scan_fuel_level |
| `0x0D8A37` | p1400_service_good_passes_limit | u8 | 20 | same | [A538] >= **it**<br>[A539] >= **it** | `0x084E80` p1400_check |
| `0x0D8A38` | p1420_service_bad_passes_limit | u8 | 20 | same | [A53B] >= **it**<br>[A53A] >= **it** | `0x085068` p1420_check |
| `0x0D8A3B` | intake_air_high_p0113_passes_limit | u8 | 8 | same | [A878] >= **it** | `0x08D912` intake_air_high_p0113 |
| `0x0D8A3C` | intake_air_low_p0112_passes_limit | u8 | 8 | same | [A879] >= **it** | `0x08D982` intake_air_low_p0112 |
| `0x0D8A3D` | p0118_coolant_high_p0118_checks_limit | u8 | 8 | same | [ABC4] >= **it** | `0x08FC1A` p0118_coolant_high |
| `0x0D8A3E` | p0117_coolant_low_p0117_checks_limit | u8 | 8 | same | [ABC5] >= **it** | `0x08FC8A` p0117_coolant_low |
| `0x0D8A3F` | crank_no_signal_p0335_no_pulse_passes_limit | u8 | 94 | same | [96A1] >= **it** | `0x06EFE4` crank_no_signal_p0335 |
| `0x0D8A40` | p0336_wrong_turns_limit | u8 | 10 | same | [96A6] >= **it** | `0x06F114` crank_count_p0336 |
| `0x0D8A41` | p0463_calls_limit | u8 | 8 | same | [9780] >= **it** | `0x0710D2` p0463_check |
| `0x0D8A42` | p0462_calls_limit | u8 | 20 | same | [9781] >= **it** | `0x071152` p0462_check |
| `0x0D8A45` | p0500_good_passes_limit | u8 | 10 | same | [AC66] >= **it**<br>[AC65] >= **it** | `0x091292` p0500_step |
| `0x0D8A46` | knock_line_high_code_knock_line_high_count_limit | u8 | 125 | same | [A364] >= **it** | `0x07F58E` knock_line_high_code |
| `0x0D8A47` | knock_line_low_code_knock_line_low_count_limit | u8 | 125 | same | [A365] >= **it** | `0x07F5EE` knock_line_low_code |
| `0x0D8A48` | supply_p0560_bad_passes_limit | u8 | 39 | same | [95B0] >= **it** | `0x06CD00` supply_p0560 |
| `0x0D8A49` | maf_volts_high_p0103_maf_high_passes_limit | u8 | 8 | same | [9550] >= **it** | `0x06BAE2` maf_volts_high_p0103 |
| `0x0D8A4A` | maf_volts_low_p0102_maf_low_passes_limit | u8 | 8 | same | [9551] >= **it** | `0x06BB52` maf_volts_low_p0102 |
| `0x0D8A4B` | tumble_stuck_closed_code_limit_high | u8 | 94 | same | ? >= **it** | `0x08DEE6` tumble_stuck_closed_code |
| `0x0D8A4C` | tumble_sensor_high_code_limit | u8 | 125 | same | [A895] >= **it** | `0x08E2FC` tumble_sensor_high_code |
| `0x0D8A4D` | tumble_sensor_low_code_limit | u8 | 125 | same | [A896] >= **it** | `0x08E364` tumble_sensor_low_code |
| `0x0D8A4E` | cam_missing_cranking_count_limit | u8 | 94 | same | [ABF5] >= **it** | `0x090272` cam_missing_cranking_count |
| `0x0D8A51` | cam_missing_start_count | u8 | 4 | same | [ABF4] >= **it** | `0x0900D2` cam_missing_running_check |
| `0x0D8A52` | cam_missing_count_limit | u8 | 14 | same | ([ABE4] + 1) >= **it**<br>[ABE4] >= **it**<br>[ABE4] = **it** or ([ABE4] + 1) or ([ABE4] - 1) | `0x090156` cam_missing_running_count |
| `0x0D8A53` | cam_missing_count_step_up | u8 | 1 | same | ([ABE4] + **it**) >= 14<br>[ABE4] = 14 or ([ABE4] + **it**) or ([ABE4] - 1)<br>returns ([ABE4] + **it**) or argument r5 | `0x090156` cam_missing_running_count |
| `0x0D8A54` | cam_missing_count_step_down | u8 | 1 | same | [ABE4] >= **it**<br>[ABE4] = 14 or ([ABE4] + 1) or ([ABE4] - **it**) | `0x090156` cam_missing_running_count |
| `0x0D8A55` | cam_valve_mon_full_duty_cam_valve1_no_current_passes_limit | u8 | 125 | same | [97E8] >= **it**<br>[97EA] >= **it**<br>[97EC] >= **it** | `0x07267E` cam_valve_mon_full_duty<br>`0x0727F0` cam_valve_mon_zero_duty |
| `0x0D8A56` | cam_valve_mon_full_duty_cam_valve1_right_passes_limit | u8 | 125 | same | [97E9] >= **it**<br>[97EB] >= **it**<br>[97ED] >= **it** | `0x07267E` cam_valve_mon_full_duty<br>`0x0727F0` cam_valve_mon_zero_duty |
| `0x0D8A57` | p0341_p0346_count_limit_1 | u8 | 4 | same | (? + 1) or (? + 1 or 1) >= **it**<br>? >= **it**<br>a cell = **it** | `0x090484` p0341_p0346_count |
| `0x0D8A58` | p0341_p0346_count_margin | u8 | 1 | same | (? + **it**) or (? + **it** or 1) >= 4<br>a cell = (? + **it**) or (? + **it** or 1)<br>returns (? + **it**) or (? + **it** or 1) | `0x090484` p0341_p0346_count |
| `0x0D8A59` | p0341_p0346_count_limit_2 | u8 | 1 | same | (? + 1) or (? + 1 or **it**) >= 4<br>a cell = (? + 1) or (? + 1 or **it**)<br>returns (? + 1) or (? + 1 or **it**) | `0x090484` p0341_p0346_count |
| `0x0D8A5A` | p0341_p0346_count_limit_3 | u8 | 1 | same | ? >= **it**<br>a cell = (? - **it**) | `0x090484` p0341_p0346_count |
| `0x0D8A5B` | dtc_P2257_p2257_bad_passes_limit | u8 | 20 | same | [95A8] >= **it** | `0x06CAFE` dtc_P2257_check |
| `0x0D8A5C` | air_pump_state_p2258_bad_passes_limit | u8 | 20 | same | [95A9] >= **it** | `0x06CB98` air_pump_state_p2258 |
| `0x0D8A5D` | air_valve_line_low_judge_air_valve_1_low_passes_limit | u8 | 20 | same | [96AC] >= **it** | `0x06F29E` air_valve_line_low_judge |
| `0x0D8A5E` | air_valve_line_high_judge_limit | u8 | 20 | same | [96AD] >= **it** | `0x06F356` air_valve_line_high_judge |
| `0x0D8A5F` | sai_pressure_sensor_low_p2432_bad_passes_limit | u8 | 4 | same | [A5E8] >= **it**<br>[A5E9] >= **it** | `0x08827A` sai_pressure_sensor_low_p2432<br>`0x088350` sai_pressure_sensor_high_p2433 |
| `0x0D8A6E` | front_sensor_pin_front_pin_1_raw_limit_high | u16 | 47042 | same | [9578] > **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A70` | front_sensor_pin_front_pin_1_raw_limit_low | u16 | 14785 | same | [9578] >= **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A72` | front_sensor_pin_limit_1 | u16 | 3015 | same | 0x0BDD88() >= **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A74` | front_sensor_pin_front_pin_2_raw_limit_high | u16 | 46413 | same | [957A] > **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A76` | front_sensor_pin_front_pin_2_raw_limit_low | u16 | 8441 | same | [957A] >= **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A78` | front_sensor_pin_limit_2 | u16 | 8 | same | [956C] >= **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A7A` | front_sensor_pin_limit_3 | u16 | 8 | same | [956E] >= **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A7C` | front_sensor_pin_limit_4 | u16 | 8 | same | [9570] >= **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A7E` | front_sensor_pin_limit_5 | u16 | 8 | same | [9572] >= **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8A80` | purge_line_p0458_low_passes_limit | u16 | 20 | same | [9648] >= **it** | `0x06E67E` purge_line_p0458 |
| `0x0D8A82` | purge_line_p0459_high_passes_limit | u16 | 20 | same | [964A] >= **it** | `0x06E6EE` purge_line_p0459 |
| `0x0D8A84` | valve_line_p04ac_bad_passes_limit | u16 | 20 | same | [9644] >= **it** | `0x06E486` valve_line_p04ac |
| `0x0D8A86` | valve_line_p04ad_bad_passes_limit | u16 | 20 | same | [9646] >= **it** | `0x06E50E` valve_line_p04ad |
| `0x0D8A94` | p0463_run_passes_limit | u16 | 375 | same | [67EC] >= **it** | `0x0710D2` p0463_check |
| `0x0D8A9A` | p0500_allowed_run_passes_limit | u16 | 250 | same | [67EC] >= **it** | `0x091246` p0500_allowed |
| `0x0D8AA8` | tumble_motor_code_on_side_limit | u16 | 10 | same | ? >= **it** | `0x08DCF2` tumble_motor_code_on_side |
| `0x0D8AAA` | tumble_motor_code_off_side_limit | u16 | 20 | same | ? >= **it** | `0x08DD28` tumble_motor_code_off_side |
| `0x0D8AAC` | tumble_stuck_closed_code_tumble_opening_travel_passes_limit | u16 | 575 | same | [90AC] >= **it** | `0x08DEE6` tumble_stuck_closed_code |
| `0x0D8AAE` | tumble_stuck_open_code_tumble_closing_travel_passes_limit | u16 | 400 | same | [90AE] >= **it** | `0x08DF40` tumble_stuck_open_code |
| `0x0D8AB4` | record55_report_wgmon_low_count_limit | u16 | 5 | same | [A87C] >= **it** | `0x08DADE` record55_report |
| `0x0D8AB6` | record56_report_wgmon_high_count_limit | u16 | 5 | same | [A87E] >= **it** | `0x08DB4E` record56_report |
| `0x0D8AB8` | cam_check_min_run_passes | u16 | 25 | same | [67EC] >= **it** | `0x0900D2` cam_missing_running_check |
| `0x0D8ACA` | sai_pressure_sensor_low_p2432_limit_mv_factor | u16 | 7510 | same | [A5E4] = word((**it** * 7.62939e-05 + 0)) | `0x08827A` sai_pressure_sensor_low_p2432 |
| `0x0D8ACC` | sai_pressure_sensor_high_p2433_limit_mv_factor | u16 | 64435 | same | [A5E6] = word((**it** * 7.62939e-05 + 0)) | `0x088350` sai_pressure_sensor_high_p2433 |
| `0x0D8AE8` | knock_cal_copy_pedal_sensor_1_scale_copy_value | f32 | 6.6 | same | [A328] = (([4036] * **it**) * 7.62939e-05) | `0x07E664` self_test_pedal_raw |
| `0x0D8B08` | front_sensor_pin_front_pin_copy_limit | f32 | 3.539 | same | [9568] > **it** | `0x06C00A` front_sensor_pin_check |
| `0x0D8B0C` | purge_line_low_count_vapour_valve_share_limit | f32 | 0.75 | same | **it** > [69F0] | `0x06E632` purge_line_low_count |
| `0x0D8B10` | purge_line_high_count_vapour_valve_share_limit | f32 | 0.25 | same | **it** > [69F0] | `0x06E6AC` purge_line_high_count |
| `0x0D8B14` | crank_check_battery_min | f32 | 8 | same | **it** > [4130] | `0x06EFE4` crank_no_signal_p0335 |
| `0x0D8B18` | crank_check_rpm_max | f32 | 3000 | same | **it** > [6624] | `0x06F0CE` crank_count_allowed |
| `0x0D8B1C` | p0463_fuel_sender_volts_limit | f32 | 7.212 | same | **it** > [6390] | `0x0710D2` p0463_check |
| `0x0D8B20` | p0462_fuel_sender_volts_limit | f32 | 0.173 | same | **it** > [6390] | `0x071152` p0462_check |
| `0x0D8B24` | p0500_wheel_speed_2_limit | f32 | 300 | same | **it** > [5FA8]<br>**it** > [5FA4] | `0x091292` p0500_step |
| `0x0D8B28` | tumble_stuck_closed_code_limit_low | f32 | 64.3 | same | **it** > argument fr4 | `0x08DEE6` tumble_stuck_closed_code |
| `0x0D8B2C` | cam_valve_mon_full_duty_cam_valve_1_duty_after_gain_limit | f32 | 99.61 | same | **it** > [91CC]<br>**it** > [91D0] | `0x07267E` cam_valve_mon_full_duty |
| `0x0D8B30` | cam_valve_mon_full_duty_cam_valve_1_current_smoothed_limit | f32 | 0.306 | same | **it** > [92F0]<br>**it** > [92F4] | `0x07267E` cam_valve_mon_full_duty |
| `0x0D8B34` | cam_valve_mon_full_duty_cam_valve_1_current_expected_limit_low | f32 | 0.08 | same | **it** > \|[9300] - [92F0]\|<br>**it** > \|[9304] - [92F4]\| | `0x07267E` cam_valve_mon_full_duty |
| `0x0D8B38` | cam_valve_mon_full_duty_cam_valve_1_current_expected_limit_high | f32 | 0.14 | same | **it** > [9300]<br>**it** > [9304] | `0x07267E` cam_valve_mon_full_duty |
| `0x0D8B3C` | cam_valve_mon_zero_duty_cam_valve_1_duty_after_gain_limit | f32 | 0.39 | same | **it** > [91CC]<br>**it** > [91D0] | `0x0727F0` cam_valve_mon_zero_duty |
| `0x0D8B40` | cam_valve_mon_zero_duty_cam_valve_1_current_smoothed_limit | f32 | 0.306 | same | **it** > [92F0]<br>**it** > [92F4] | `0x0727F0` cam_valve_mon_zero_duty |
| `0x0D9E5C` | cam_duty_select_limit | u8 | 0 | same | **it** = 0 | `0x07267E` cam_valve_mon_full_duty |

## Cells in the list

| Cell | Project name |
|---|---|
| `[210C]` | throttle_stop_keyon |
| `[211C]` | throttle_stop_keyoff |
| `[2184]` | coolant_at_engine_stop |
| `[218C]` | coolant_at_engine_stop_2 |
| `[21FC]` | pedal_rest_relearn_count |
| `[2234]` | coldest_temp_last_real_drive |
| `[2334]` | key_on_passes |
| `[24E8]` | cam_rest_angle_learned_ch0 |
| `[2500]` | tank_pressure_key_on_readings |
| `[2520]` | fuel_level_lowest |
| `[2528]` | fuel_level_highest |
| `[2530]` | fuel_check_air |
| `[2574]` | p0420_number |
| `[2BFA]` | misfire_test_coil_every |
| `[2BFC]` | misfire_test_injector_length |
| `[2BFE]` | misfire_test_cylinder_length |
| `[2F64]` | air_pump_passes_on |
| `[2F68]` | air_pump_passes_over_25gs |
| `[2F6C]` | air_pump_passes_over_40gs |
| `[2F70]` | air_pump_passes_over_15v |
| `[2F80]` | air_pump_off_passes |
| `[30A0]` | p0128_outside_temp |
| `[30D8]` | p0116_readings |
| `[31E0]` | vapour_step_kept_second |
| `[34B0]` | leak_step_9_time_limit |
| `[365C]` | air_pump_time_1 |
| `[3694]` | wake_timer_count |
| `[4024]` | adc_results_32 |
| `[4032]` | adc_tank_pressure |
| `[4036]` | adc_in_09_pedal_sensor_1 |
| `[4040]` | manifold_pressure_raw |
| `[4042]` | maf_sensor_counts |
| `[40C8]` | front_o2_resistance_ohms |
| `[40E0]` | front_o2_sensor_ma |
| `[4130]` | battery_voltage |
| `[4144]` | coolant_temp_from_adc |
| `[42FC]` | manifold_pressure_4ms |
| `[5C14]` | front_heater_duty_smoothed |
| `[5C28]` | front_heater_duty_out |
| `[5E94]` | gearbox_torque_request |
| `[5FA4]` | wheel_speed_1 |
| `[5FA8]` | wheel_speed_2 |
| `[61FC]` | manifold_pressure_mean |
| `[6200]` | manifold_mean_change |
| `[620C]` | manifold_pressure |
| `[6228]` | throttle_pos_main_unit |
| `[6242]` | throttle_plate_counts |
| `[6244]` | throttle_counts_magnified |
| `[62DC]` | throttle_plate_angle |
| `[62F0]` | throttle_opening_change |
| `[62F8]` | plate_opening_above_idle_plate |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_at_start |
| `[6358]` | coolant_at_start_request_70_on_fault |
| `[635C]` | coolant_at_start_request |
| `[6364]` | intake_air_temp |
| `[637C]` | fuel_level_avg |
| `[6390]` | fuel_sender_volts |
| `[63B0]` | battery_voltage_lag |
| `[63B4]` | airflow_last_sample |
| `[63C4]` | mass_airflow_gps |
| `[63CC]` | airflow_half_lag_32ms |
| `[63D8]` | airflow_plain_copy |
| `[63F8]` | engine_load |
| `[63FC]` | load_cell_delta |
| `[64A0]` | pedal_travel_after_zero |
| `[64A4]` | pedal2_travel_after_zero |
| `[653C]` | front_o2_lambda_atm_comp |
| `[6540]` | front_o2_lambda_lag |
| `[654C]` | front_lambda_no_altitude |
| `[655C]` | sai_pressure_slow |
| `[6570]` | air_pump_line_pressure |
| `[6574]` | air_pump_rise_mmhg |
| `[6598]` | throttle_motor_supply_volts |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[67E8]` | task9_passes_since_start |
| `[67EA]` | seconds_since_start_1024ms |
| `[67EC]` | passes_since_cranking |
| `[67EE]` | seconds_since_start |
| `[67F0]` | start_stumble_score |
| `[682C]` | coldest_temp_since_start_cell |
| `[6898]` | atm_pressure_current |
| `[69EC]` | key_on_passes_task9 |
| `[69F0]` | vapour_valve_share |
| `[69F4]` | vapour_flow_gps |
| `[6A22]` | vapour_valve_open_passes |
| `[6B30]` | catalyst_heat_est |
| `[76D4]` | afc_correction |
| `[77C8]` | cl_lambda_target_out |
| `[7A44]` | vapour_fuel_taken_out |
| `[7D68]` | fn_03CD4A_out |
| `[7E64]` | tank_pressure_test_value |
| `[7E68]` | test_pressure |
| `[7EC8]` | clutch_lift_retard_deg |
| `[7FBC]` | cold_start_retard |
| `[803C]` | gearbox_timing_retard |
| `[805C]` | tip_in_timing_pull |
| `[80C4]` | timing_term_one_call_zero |
| `[895C]` | idle_speed_target_final |
| `[8C9C]` | ecu_test_step |
| `[8CE0]` | motor_position_target |
| `[8D4C]` | servo_duty_percent |
| `[8D7C]` | rear_o2_heater_duty_pct |
| `[8EAC]` | engine_off_seconds_keyon |
| `[90AC]` | tumble_opening_travel_passes |
| `[90AE]` | tumble_closing_travel_passes |
| `[91CC]` | cam_valve_1_duty_after_gain |
| `[91D0]` | cam_valve_2_duty_after_gain |
| `[92F0]` | cam_valve_1_current_smoothed |
| `[92F4]` | cam_valve_2_current_smoothed |
| `[9300]` | cam_valve_1_current_expected |
| `[9304]` | cam_valve_2_current_expected |
| `[9314]` | ctl7904_window_low |
| `[9318]` | ctl7904_window_high |
| `[9320]` | front_stuck_passes |
| `[9321]` | front_stuck_low_passes |
| `[9322]` | front_stuck_high_passes |
| `[9324]` | front_signal_max |
| `[9328]` | front_signal_min |
| `[9334]` | front_stuck_low_limit_scan |
| `[9336]` | front_stuck_high_limit_scan |
| `[9338]` | front_moves_limit_scan |
| `[933C]` | front_stuck_rear_volts |
| `[9340]` | target_trim_for_stuck_test |
| `[9344]` | front_resistance_for_stuck_test |
| `[9348]` | purge_part_for_stuck_test |
| `[934C]` | rear_target_for_stuck_test |
| `[9350]` | target_part_for_stuck_test |
| `[9358]` | front_o2_airflow_smooth |
| `[935C]` | front_test_load_change |
| `[9360]` | front_lambda_mean_15 |
| `[9364]` | front_lambda_smoothed_tenth |
| `[9368]` | front_lambda_plain |
| `[936C]` | front_mean_lowest |
| `[9374]` | front_mean_highest |
| `[9384]` | front_sharp_swing_mean |
| `[9388]` | front_sharp_airflow_change_sum |
| `[938C]` | front_lambda_smoothed_half |
| `[93A4]` | front_lambda_for_levels |
| `[93B0]` | front_rich_turn_extra_ms |
| `[93B4]` | front_lean_turn_extra_ms |
| `[93B8]` | front_rich_turn_still_ms |
| `[93BC]` | front_o2_lean_turn_ms |
| `[93C0]` | front_swing_ms_one_side |
| `[93C4]` | front_swing_share |
| `[93C8]` | front_fast_lowest |
| `[93CC]` | front_fast_highest |
| `[93D0]` | front_lambda_for_swings |
| `[93DC]` | front_swing_ms_other_side |
| `[93E4]` | front_test_fuel_centre |
| `[93E8]` | front_o2_signal_smooth |
| `[93EC]` | front_test_middle_lambda |
| `[93F0]` | front_target_before_test |
| `[93F4]` | swing_a_lowest_now |
| `[93F8]` | swing_a_highest_now |
| `[93FC]` | swing_a_highest_before |
| `[9400]` | swing_b_lowest_now |
| `[9404]` | swing_b_lowest_before |
| `[9408]` | swing_b_highest_now |
| `[940C]` | o2test_middle_and_turn_mark_value_2 |
| `[9410]` | o2test_middle_and_turn_mark_value_3 |
| `[9414]` | front_half_swing_middle |
| `[9418]` | o2test_swing_centre_shift |
| `[9424]` | o2test_mean_flow_rpm_a_value_3 |
| `[9428]` | o2test_mean_flow_rpm_a_value_4 |
| `[9434]` | o2test_mean_flow_rpm_a_value_7 |
| `[9444]` | o2test_mean_flow_rpm_b_value_3 |
| `[9448]` | o2test_mean_flow_rpm_b_value_4 |
| `[9454]` | o2test_mean_flow_rpm_b_value_7 |
| `[945C]` | o2mon_lambda_copies_passes |
| `[945E]` | front_sharp_calls |
| `[9460]` | front_sharp_calls_used |
| `[9462]` | front_level |
| `[946A]` | o2mon_turn_dwell_passes |
| `[946E]` | front_rich_turns |
| `[9470]` | front_lean_turns |
| `[947E]` | o2mon_side_timers_value_2 |
| `[9486]` | swing_wait_after_step |
| `[9498]` | front_o2_delay_a |
| `[94A0]` | front_o2_delay_b |
| `[94A2]` | front_mean_passes_restart |
| `[94A3]` | front_mean_passes_all |
| `[94A4]` | front_o2_test_square_wave_passes_2 |
| `[94A5]` | front_swing_waves |
| `[94A6]` | front_delay_a_swings |
| `[94A7]` | front_delay_b_swings |
| `[94BC]` | front_o2_test_sum |
| `[94C0]` | vapour_flow_last_pass_front |
| `[94D0]` | no_cut_passes_front_delay |
| `[94D2]` | front_data_valve_closed_passes |
| `[94D4]` | front_data_load_steady_passes |
| `[94D6]` | no_cut_passes_front_slow |
| `[94D8]` | front_test_sample_limit |
| `[94DA]` | fast_enough_passes_front |
| `[94DC]` | front_test_rpm_airflow_passes |
| `[94DE]` | front_test_catalyst_passes |
| `[94E0]` | steady_load_passes_front |
| `[94E2]` | front_test_valve_passes |
| `[94E4]` | movement_sample_divider |
| `[94E5]` | sharpness_sample_divider |
| `[94E6]` | load_change_divider |
| `[951C]` | front_o2_data_conditions_value_2 |
| `[951E]` | front_o2_data_conditions_passes |
| `[9520]` | front_o2_data_conditions_passes_2 |
| `[952A]` | front_o2_test_gate_value |
| `[952C]` | front_test_closed_loop_passes |
| `[952E]` | front_o2_test_gate_value_2 |
| `[9530]` | front_o2_test_gate_passes |
| `[9532]` | front_o2_test_gate_passes_2 |
| `[9542]` | front_heater_limit_scan |
| `[9544]` | passes_without_fuel_cut_p0030 |
| `[9545]` | p0030_conditions_passes |
| `[9546]` | p0030_judge_passes |
| `[9547]` | p0030_judge_passes_2 |
| `[9548]` | p0031_wrong_passes |
| `[954A]` | p0032_wrong_passes |
| `[9550]` | maf_high_passes |
| `[9551]` | maf_low_passes |
| `[955A]` | maf_low_under_load_passes |
| `[955C]` | maf_high_at_idle_passes |
| `[955E]` | maf_high_at_idle_passes_coded |
| `[9560]` | maf_low_passes_service |
| `[9562]` | maf_high_passes_service |
| `[9564]` | front_heater_duty_p0134 |
| `[9568]` | front_pin_40D0_copy |
| `[956C]` | front_sensor_pin_check_passes |
| `[956E]` | front_sensor_pin_check_passes_2 |
| `[9570]` | front_sensor_pin_check_passes_3 |
| `[9572]` | front_sensor_pin_check_passes_4 |
| `[9574]` | P0134_front_o2_cold_passes |
| `[9576]` | P0134_front_o2_cold_passes_2 |
| `[9578]` | front_pin_1_raw |
| `[957A]` | front_pin_2_raw |
| `[957C]` | pedal_2_opening_over_rest |
| `[9580]` | pedal_sensors_agree_passes |
| `[9582]` | pedal_sensors_differ_passes |
| `[9588]` | pedal_sensors_may_differ |
| `[9590]` | pedal1_not_high_passes |
| `[9592]` | pedal_1_too_high_passes |
| `[9594]` | pedal1_not_low_passes |
| `[9596]` | pedal_1_too_low_passes |
| `[959C]` | pedal2_not_high_passes |
| `[959E]` | pedal_2_too_high_passes |
| `[95A0]` | pedal2_not_low_passes |
| `[95A2]` | pedal_2_too_low_passes |
| `[95A8]` | p2257_bad_passes |
| `[95A9]` | p2258_bad_passes |
| `[95AC]` | p04db_bad_passes |
| `[95B0]` | p0560_bad_passes |
| `[95C0]` | brake_5FC5_on_alone_times |
| `[95C1]` | brake_5FC5_off_alone_times |
| `[95C2]` | brake_5FC4_on_alone_times |
| `[95C3]` | brake_5FC4_off_alone_times |
| `[95C4]` | brake_right_times |
| `[95DA]` | u0073_good_passes |
| `[95DC]` | u0122_good_passes |
| `[95DE]` | u0416_good_passes |
| `[95F0]` | air_pressure_change_sum |
| `[95F4]` | pump_line_volt_max |
| `[95F8]` | pump_line_volt_min |
| `[95FC]` | air_pump_pressure_at_start |
| `[9608]` | pump_line_look_passes |
| `[960A]` | p1410_bad_windows |
| `[9618]` | air_pressure_reference |
| `[961C]` | air_pressure_window_lowest |
| `[9620]` | air_pump_and_valves_off_passes |
| `[9622]` | airflow_ok_passes_air_valve |
| `[9624]` | no_cut_passes_air_valve |
| `[9626]` | outside_pressure_look_passes |
| `[9628]` | pump_stopped_passes |
| `[962A]` | p2444_pressure_high_passes |
| `[962C]` | p2444_pressure_low_passes |
| `[9636]` | cruise_button_5FC2_held_passes |
| `[9638]` | cruise_button_5FC3_held_passes |
| `[963A]` | cruise_button_5FC1_held_passes |
| `[9640]` | stalk_buttons_free_passes |
| `[9644]` | p04ac_bad_passes |
| `[9646]` | p04ad_bad_passes |
| `[9648]` | p0458_low_passes |
| `[964A]` | p0459_high_passes |
| `[9650]` | cam_rest_rpm_max |
| `[9654]` | cam_rest_rpm_min |
| `[9658]` | cam_rest_angle_corrected_value |
| `[965C]` | cam_rest_angle_corrected_value_2 |
| `[9660]` | cam_rest_angle_max_1 |
| `[9664]` | cam_rest_angle_min_1 |
| `[9670]` | cam_rest_angle_max_2 |
| `[9674]` | cam_rest_angle_min_2 |
| `[9678]` | cam_rest_angle_learn_passes |
| `[9688]` | power_steering_same_passes |
| `[968A]` | neutral_same_passes |
| `[968C]` | cam_rest_mon_cam_still_passes |
| `[968E]` | cam_rest_mon_cam_still_passes_2 |
| `[9690]` | cam_rest_mon_vs_learned_passes |
| `[9692]` | cam_rest_mon_window_passes |
| `[9694]` | cam_rest_mon_window_passes_2 |
| `[96A1]` | p0335_no_pulse_passes |
| `[96A6]` | p0336_wrong_turns |
| `[96AC]` | air_valve_1_low_passes |
| `[96AD]` | air_valve_line_high_judge_passes |
| `[96B8]` | p1449_bad_passes |
| `[96BC]` | tank_pressure_last |
| `[96E8]` | tank_pressure_since_jump |
| `[96EC]` | tank_valves_since_worked |
| `[96F0]` | key_on_pressure_mean |
| `[96FC]` | p0451_far_passes |
| `[96FE]` | p0451_near_passes |
| `[9728]` | self_test_first_look_passes |
| `[974C]` | throttle_motor_supply_missing_passes |
| `[974E]` | throttle_motor_supply_stays_passes |
| `[9780]` | p0463_calls |
| `[9781]` | p0462_calls |
| `[9788]` | fuel_check_metres |
| `[9794]` | pair4_answer |
| `[9798]` | program_steps_right_calls |
| `[979A]` | program_steps_wrong_calls |
| `[97A0]` | p0230_bad_passes |
| `[97A4]` | trim_limit_lean |
| `[97A8]` | trim_limit_rich |
| `[97AC]` | vapour_valve_hold_off_passes |
| `[97B0]` | max0_653C_m_77C8_p_76D4_p_afl |
| `[97B4]` | fuel_correction_judged |
| `[97B8]` | lean_code_events |
| `[97B9]` | rich_code_steps |
| `[97C8]` | lean_rich_6254_passes |
| `[97C9]` | vapour_valve_on_passes |
| `[97CA]` | mixture_valve_pause_passes |
| `[97DC]` | lean_passes |
| `[97DD]` | rich_passes |
| `[97DE]` | lean_count_p0171_passes |
| `[97DF]` | rich_code_passes |
| `[97E0]` | lean_back_passes |
| `[97E1]` | lean_back_passes_same |
| `[97E2]` | rich_back_passes |
| `[97E3]` | rich_back_passes_same |
| `[97E8]` | cam_valve1_no_current_passes |
| `[97E9]` | cam_valve1_right_passes_97E9 |
| `[97EA]` | cam_valve2_no_current_passes |
| `[97EB]` | cam_valve2_right_passes_97EB |
| `[97EC]` | cam_valve1_extra_current_passes |
| `[97ED]` | cam_valve1_right_passes_97ED |
| `[9824]` | catalyst_number_raw |
| `[9828]` | catalyst_number |
| `[9834]` | catalyst_mean_airflow |
| `[9838]` | catalyst_airflow_change |
| `[9844]` | catalyst_rear_fall_time_value |
| `[9846]` | catalyst_rear_fall_passes |
| `[9850]` | p0420_limit |
| `[9888]` | catalyst_front_swing_min |
| `[988C]` | catalyst_front_swing_needed |
| `[9894]` | catalyst_test_passes_needed |
| `[9896]` | catalyst_measuring_passes |
| `[98B0]` | lambda_target_for_catalyst |
| `[98B8]` | front_lambda_for_catalyst |
| `[98C0]` | purge_part_for_catalyst |
| `[98C4]` | target_part_for_catalyst |
| `[98C8]` | afc_for_catalyst |
| `[98D0]` | rear_volts_639c_for_catalyst |
| `[98D4]` | rear_volts_unfiltered_for_catalyst |
| `[98D8]` | catalyst_test_measuring_flag_passes |
| `[98DA]` | catalyst_test_measuring_flag_passes_2 |
| `[98DC]` | catalyst_measuring_run_passes |
| `[98DE]` | catalyst_cut_wait_passes |
| `[98E2]` | catalyst_front_swing_sum_passes |
| `[98E3]` | catalyst_rear_swing_sum_passes |
| `[98E4]` | catalyst_test_measuring_flag_passes_3 |
| `[98E5]` | catalyst_lambda_on_target_passes |
| `[98E6]` | catalyst_start_mark |
| `[9908]` | misfire_sig_D_in_use |
| `[9944]` | misfire_speed_drop_2_to_3_back |
| `[9948]` | misfire_speed_drop_4_to_5_back |
| `[9A38]` | misfire_limit_coolant_factor_1 |
| `[9A3C]` | misfire_limit_coolant_factor_2 |
| `[9A44]` | misfire_limit_factor_cruise_held |
| `[9A48]` | misfire_mon_threshold_mult |
| `[9A4C]` | misfire_limit_retard_shift |
| `[9A50]` | misfire_rpm_change |
| `[9A54]` | misfire_pressure_least |
| `[9A8C]` | misfire_cell_rpm |
| `[9F74]` | misfire_snapshot_rpm |
| `[9F78]` | misfire_snapshot_load |
| `[9F7C]` | misfire_snapshot_coolant |
| `[9F80]` | misfire_200_shares |
| `[9F84]` | misfire_200_share_2 |
| `[9F88]` | misfire_200_share_3 |
| `[9FA0]` | misfire_windows_since_start |
| `[9FA2]` | misfire_start_delay |
| `[9FA8]` | misfire_mon_event_count_400 |
| `[9FAC]` | misfire_learn_round_left |
| `[9FB6]` | misfire200_similar_bad |
| `[9FBA]` | misfire1000_similar_bad |
| `[9FC7]` | misfire_delay_firings |
| `[9FC8]` | misfire_passes_since_throttle_jump |
| `[9FC9]` | misfire_rough_passes_200 |
| `[9FCA]` | misfire_rough_passes_in_1000_turns |
| `[9FCC]` | misfire_same_pattern_repeats |
| `[9FCD]` | misfire_windows_to_discard |
| `[9FCF]` | misfire_limit_in_1000_turns |
| `[9FD0]` | misfire_1000_limit_2 |
| `[A01B]` | misfire_learn_cell |
| `[A01D]` | misfire_learn_wait |
| `[A157]` | misfire_test_coil_cylinders |
| `[A158]` | misfire_test_injector_single |
| `[A159]` | misfire_test_injector_pairs |
| `[A15A]` | misfire_test_injector_pairs_b |
| `[A198]` | misfire_rpm |
| `[A1AC]` | misfire_A_limit_1 |
| `[A1B0]` | misfire_b_rpm_limit |
| `[A1F0]` | misfire_rpm_compare_divider |
| `[A1F5]` | misfire_too_lean_passes |
| `[A1F6]` | misfire_wait_starter |
| `[A1F7]` | misfire_wait_cut |
| `[A1F8]` | misfire_wait_purge |
| `[A200]` | misfire_firings_since_last |
| `[A208]` | misfire_switches_same_passes |
| `[A229]` | injector_1_bad_count |
| `[A22A]` | injector_2_bad_count |
| `[A22B]` | injector_3_bad_count |
| `[A235]` | coil_1_bad_count |
| `[A236]` | coil_2_bad_count |
| `[A237]` | coil_3_bad_count |
| `[A248]` | p219a_roughness_newest |
| `[A24C]` | p219a_roughness_1_before |
| `[A250]` | p219a_roughness_2_before |
| `[A26C]` | p219a_window_count |
| `[A26E]` | p219a_driving_window_count |
| `[A296]` | p219a_purge_passes |
| `[A298]` | p219a_switch_wait |
| `[A2A0]` | torque_self_test_good_count |
| `[A2A2]` | torque_self_test_bad_count |
| `[A2F0]` | test_7EC02_sum |
| `[A328]` | torque_test_pedal_again |
| `[A32C]` | test_7E664_pedal_copy |
| `[A338]` | torque_test_fixed_sum |
| `[A348]` | idle_code_map_lowest |
| `[A34C]` | idle_code_map_highest |
| `[A350]` | idle_code_map_steady_count |
| `[A351]` | idle_code_low_steps |
| `[A352]` | idle_code_high_steps |
| `[A357]` | idle_code_low_good_count |
| `[A358]` | idle_code_high_good_count |
| `[A359]` | idle_code_low_count_78 |
| `[A35A]` | idle_code_high_count_78 |
| `[A35B]` | idle_code_ac_steady_passes |
| `[A35C]` | idle_code_neutral_steady_passes |
| `[A35E]` | idle_code_no_anti_stall_count |
| `[A364]` | knock_line_high_count |
| `[A365]` | knock_line_low_count |
| `[A368]` | closed_stop_bad_passes |
| `[A36A]` | closed_stop_good_passes |
| `[A378]` | motor_duty_high_passes |
| `[A37A]` | motor_duty_high_passes_slow |
| `[A37C]` | motor_duty_good_passes |
| `[A384]` | motor_supply_missing_passes |
| `[A386]` | motor_supply_good_passes |
| `[A388]` | motor_supply_stays_passes |
| `[A38A]` | motor_supply_off_passes |
| `[A394]` | neutral_auto_off_passes |
| `[A395]` | neutral_auto_on_passes |
| `[A396]` | neutral_trips_stuck_on |
| `[A397]` | neutral_trips_stuck_off |
| `[A398]` | neutral_trips_stuck_on_second |
| `[A399]` | neutral_trips_stuck_off_second |
| `[A3B4]` | p0137_passes_since_cut_began |
| `[A3B8]` | rear_o2_trim_limit |
| `[A3BC]` | rear_o2_test_permit_passes |
| `[A3BE]` | rear_o2_test_permit_passes_2 |
| `[A3C0]` | p0138_report_passes |
| `[A3C2]` | p0137_heater_on_passes |
| `[A3C4]` | p0137_verdict_passes |
| `[A3C6]` | p0137_verdict_passes_2 |
| `[A3C8]` | p0137_verdict_passes_3 |
| `[A3CE]` | p0137_zone_bit4_passes |
| `[A3D8]` | cut_start_rpm |
| `[A3DC]` | cut_start_temp_estimate |
| `[A3E0]` | cut_lean_passes |
| `[A3E4]` | p0140_highest_volts_now |
| `[A3E8]` | p0140_lowest_volts_now |
| `[A3EC]` | p0140_high_half_passes |
| `[A3EE]` | p0140_low_half_passes |
| `[A3F2]` | p0140_lean_cuts_a |
| `[A3F3]` | p0140_lean_cuts_b |
| `[A404]` | p0140_highest_wanted_mv |
| `[A406]` | p0140_lowest_wanted_mv |
| `[A408]` | p0140_service_highest_wanted_mv |
| `[A40A]` | p0140_service_lowest_wanted_mv |
| `[A40C]` | p0140_service_swing_wanted_mv |
| `[A410]` | p0140_rear_target |
| `[A428]` | p0141_passes |
| `[A42C]` | rear_heater_line_passes |
| `[A42E]` | rear_heater_line_passes_2 |
| `[A434]` | rear_heater_duty_for_line_test |
| `[A43E]` | output_chip_silent_passes |
| `[A440]` | output_chip_bad_answer_passes |
| `[A444]` | open_spring_start_position |
| `[A448]` | open_spring_good_passes |
| `[A450]` | rear_test_fuel_flow |
| `[A454]` | exhaust_temp_running_share |
| `[A458]` | exhaust_temp_gap |
| `[A45C]` | exhaust_temp_heat_input |
| `[A460]` | rear_heater_power_share |
| `[A464]` | exhaust_temp_start_value |
| `[A468]` | exhaust_temp_lag_factor |
| `[A46C]` | exhaust_temp_gas_part |
| `[A470]` | exhaust_temp_heater_aim |
| `[A474]` | exhaust_temp_sensor_part |
| `[A478]` | exhaust_temp_speed_lagged |
| `[A484]` | exhaust_temp_estimate_rear_sensor_test |
| `[A48A]` | rear_fall_passes |
| `[A48C]` | rear_heater_warm_passes |
| `[A48E]` | rear_heater_on_passes |
| `[A490]` | rear_heater_warm_timer_passes |
| `[A492]` | exhaust_temp_cut_passes |
| `[A494]` | rear_fall_done |
| `[A4A0]` | rear_fall_limit_ms |
| `[A4A4]` | rear_fall_volts |
| `[A4B6]` | exhaust_temp_settling_passes |
| `[A4B8]` | rear_fall_passes_after_cut |
| `[A4B9]` | rear_fall_passes_still_high |
| `[A4C2]` | exhaust_temp_warming_passes |
| `[A4C4]` | rear_rise_step_now |
| `[A4C8]` | rear_rise_largest_step |
| `[A4CC]` | rear_rise_smallest_step |
| `[A4D2]` | rear_rise_passes |
| `[A4D4]` | rear_rise_done |
| `[A4DE]` | rear_rise_limit_ms |
| `[A4E0]` | rear_rise_volts |
| `[A4E8]` | rear_rise_step_last |
| `[A4EC]` | rear_rise_heater_warm_passes |
| `[A4EE]` | rear_rise_heater_on_passes |
| `[A4F2]` | rear_rise_steady_passes |
| `[A4F4]` | rear_rise_passes_still_low |
| `[A4F6]` | rear_rise_passes_waiting |
| `[A4F8]` | rear_rise_passes_after_cut |
| `[A504]` | rear_cut_lowest_volts |
| `[A508]` | rear_cut_pass_count |
| `[A50A]` | rear_stuck_rich_passes |
| `[A514]` | rear_cut_limit_ms |
| `[A516]` | rear_cut_plain_fuel_passes |
| `[A51B]` | rear_cut_tier |
| `[A51C]` | rear_cut_volts |
| `[A524]` | rear_stuck_lean_verdict_passes |
| `[A52A]` | rear_lean_limit_passes |
| `[A530]` | rear_lean_test_volts |
| `[A538]` | p1400_service_good_passes |
| `[A539]` | p1400_service_bad_passes |
| `[A53A]` | p1420_service_good_passes |
| `[A53B]` | p1420_service_bad_passes |
| `[A544]` | p0441_valve_ramp |
| `[A548]` | p0441_shut_mean_pressure |
| `[A55C]` | p0441_no_purge_mean |
| `[A560]` | p0441_passive_poor_limit |
| `[A562]` | p0441_wait |
| `[A564]` | p0441_active_passes |
| `[A56E]` | p0441_no_purge_passes |
| `[A570]` | p0441_purge_passes |
| `[A57A]` | p0068_low_passes |
| `[A57C]` | p0068_high_passes |
| `[A584]` | p2431_pressure_at_key_on |
| `[A589]` | p2431_bad_passes |
| `[A58A]` | p2431_good_passes |
| `[A598]` | double_values_good_count |
| `[A59A]` | double_values_bad_count |
| `[A5D4]` | rom_region_good_checks |
| `[A5D6]` | rom_region_bad_checks |
| `[A5D8]` | return_spring_start_position |
| `[A5DC]` | return_spring_passes_fallen |
| `[A5E4]` | p2432_limit_mv |
| `[A5E6]` | p2433_limit_mv |
| `[A5E8]` | p2432_bad_passes |
| `[A5E9]` | p2433_bad_passes |
| `[A5EC]` | air_line_volts_48ms_ago |
| `[A5F0]` | air_line_volts_smoothed |
| `[A5F4]` | air_line_pressure_pump_start |
| `[A5F8]` | air_pump_pressure_rise_now |
| `[A600]` | p0410_rise_limit |
| `[A698]` | air_valve_1_shut_volts |
| `[A6A4]` | air_both_shut_pressure |
| `[A6A8]` | air_both_shut_volts |
| `[A6C0]` | air_valve_2_shut_volts |
| `[A6C8]` | air_flow_in_shut_pressure |
| `[A6CC]` | air_flow_valve_1_shut |
| `[A6D0]` | air_flow_valve_2_shut |
| `[A6E8]` | air_pressure_rise_smoothed |
| `[A6F0]` | air_service_step_1_rise |
| `[A6F4]` | air_service_step_2_rise |
| `[A704]` | air_service_step_2_need |
| `[A710]` | air_service_step_3_need |
| `[A716]` | air_pulse_valve_1_count |
| `[A71A]` | air_pulse_valve_2_count |
| `[A71E]` | air_pulse_both_shut_passes |
| `[A720]` | air_step_1_readings |
| `[A722]` | air_step_2_readings |
| `[A724]` | air_step_3_readings |
| `[A726]` | air_pump_service_passes |
| `[A728]` | air_service_shut_passes |
| `[A72C]` | air_pulse_valve_1_windows |
| `[A72D]` | air_pulse_valve_2_windows |
| `[A72E]` | air_swing_valve_1_passes |
| `[A72F]` | air_swing_valve_2_passes |
| `[A730]` | air_pulse_both_shut_windows |
| `[A7AC]` | air_flow_valve_1_raw |
| `[A7B0]` | air_flow_valve_2_raw |
| `[A7B8]` | air_valve_step_wait_passes |
| `[A7BA]` | air_valve_state_1_passes |
| `[A7BC]` | air_valve_state_2_passes |
| `[A7BE]` | air_valve_state_3_passes |
| `[A7C0]` | air_valve_state_4_passes |
| `[A7DA]` | p0410_pump_passes |
| `[A7DC]` | p0410_airflow_passes |
| `[A7DE]` | p0410_poor_passes |
| `[A7E0]` | p0410_good_passes |
| `[A7E2]` | air_valve_test_no_cut_passes |
| `[A7E4]` | air_valve_test_airflow_passes |
| `[A7E6]` | air_pulse_test_no_cut_passes |
| `[A7E8]` | air_pulse_test_passes |
| `[A7EA]` | air_both_shut_test_no_cut_passes |
| `[A7EC]` | air_both_shut_test_load_passes |
| `[A7EE]` | air_valve_steps_airflow_passes |
| `[A7F0]` | air_pulse_valve_1_state_passes |
| `[A7F2]` | air_pulse_valve_2_state_passes |
| `[A7F4]` | air_pulse_low_airflow_passes |
| `[A7F6]` | air_swing_valve_1_airflow_passes |
| `[A7F8]` | air_swing_valve_2_airflow_passes |
| `[A7FA]` | air_pulse_both_shut_state_passes |
| `[A7FC]` | air_step_1_pump_passes |
| `[A7FE]` | air_step_1_state_passes |
| `[A800]` | air_service_step_1_state_passes |
| `[A802]` | air_service_step_2_state_passes |
| `[A804]` | air_service_steady_passes |
| `[A806]` | air_service_step_1_good_passes |
| `[A808]` | air_service_step_1_bad_passes |
| `[A80A]` | air_service_step_2_good_passes |
| `[A80C]` | air_service_step_2_bad_passes |
| `[A80E]` | air_service_shut_state_passes |
| `[A810]` | air_service_shut_good_passes |
| `[A812]` | air_service_shut_bad_passes |
| `[A814]` | air_service_step_3_good_passes |
| `[A816]` | air_service_step_3_bad_passes |
| `[A818]` | air_pump_passes_since_on |
| `[A820]` | code_values_3060_flag |
| `[A821]` | p2096_times_reached |
| `[A828]` | rear_trim_centre_checked |
| `[A82C]` | rear_trim_codes_ready_passes |
| `[A82D]` | p2097_passes |
| `[A82E]` | p2096_passes |
| `[A82F]` | p2097_good_passes |
| `[A830]` | p2096_good_passes |
| `[A831]` | p2097_good_same_state_passes |
| `[A832]` | p2096_good_same_state_passes |
| `[A833]` | p2097_passes_failed_before |
| `[A834]` | p2096_passes_failed_before |
| `[A835]` | p2097_good_passes_failed_before |
| `[A836]` | p2096_good_passes_failed_before |
| `[A837]` | p2097_good_same_state_passes_failed_before |
| `[A838]` | p2096_good_same_state_passes_failed_before |
| `[A842]` | starter_relay_high_passes |
| `[A844]` | starter_relay_crank_passes |
| `[A850]` | p0616_crank_passes |
| `[A856]` | p0617_signal_passes |
| `[A858]` | p0111_intake_air_highest |
| `[A85C]` | p0111_intake_air_lowest |
| `[A863]` | p0111_stops |
| `[A864]` | p0111_airflow_passes |
| `[A86C]` | p0111_air_wanted |
| `[A870]` | p0111_speed_ok_passes |
| `[A873]` | p0111_speed_passes |
| `[A874]` | p0111_stop_seconds_wanted |
| `[A878]` | p0113_passes |
| `[A879]` | p0112_passes |
| `[A87C]` | wgmon_low_count |
| `[A87E]` | wgmon_high_count |
| `[A895]` | tumble_sensor_high_code_passes |
| `[A896]` | tumble_sensor_low_code_passes |
| `[A8A0]` | p0128_model_heat_in |
| `[A8A4]` | p0128_model_heat_slow |
| `[A8A8]` | modelled_coolant_raw |
| `[A8AC]` | modelled_coolant |
| `[A8B0]` | p0128_coolant_wanted |
| `[A8C0]` | p0128_sum_ms |
| `[A8C8]` | p0128_extra_start_time_steps |
| `[AB5C]` | p0128_list_place |
| `[AB5D]` | p0128_model_divider |
| `[AB5E]` | p0128_sum_divider |
| `[AB64]` | plate_1_opening |
| `[AB6C]` | p2135_limit |
| `[AB70]` | p2135_bad_calls_kept |
| `[AB72]` | p2135_bad_calls |
| `[AB74]` | p2135_good_calls |
| `[AB7C]` | p0123_high_calls |
| `[AB7E]` | p0123_bad_calls_kept |
| `[AB80]` | p0123_bad_calls |
| `[AB82]` | p0122_good_calls |
| `[AB84]` | p0122_bad_calls_kept |
| `[AB86]` | p0122_bad_calls |
| `[AB90]` | p0223_high_calls |
| `[AB92]` | p0223_bad_calls_kept |
| `[AB94]` | p0223_bad_calls |
| `[AB96]` | p0222_low_calls |
| `[AB98]` | p0222_bad_calls_kept |
| `[AB9A]` | p0222_bad_calls |
| `[ABA4]` | p060b_bad_calls_kept |
| `[ABA6]` | p060b_bad_calls |
| `[ABA8]` | p060b_good_calls |
| `[ABAC]` | p060b_magnified_end |
| `[ABB0]` | p0125_coolant_coldest |
| `[ABB8]` | p0125_ms_allowed |
| `[ABC4]` | p0118_checks |
| `[ABC5]` | p0117_checks |
| `[ABCC]` | p0116_coolant_mean |
| `[ABDC]` | p0116_bad_passes |
| `[ABDE]` | p0116_good_passes |
| `[ABE4]` | cam_missing_running_count_value |
| `[ABF4]` | cam_missing_count |
| `[ABF5]` | cam_missing_cranking_passes |
| `[AC00]` | cam_follow_window_passes |
| `[AC08]` | cam_1_target_change |
| `[AC0C]` | cam_track_ch0_target_sum |
| `[AC10]` | cam_track_ch0_upper_limit |
| `[AC14]` | cam_track_ch0_lower_limit |
| `[AC24]` | cam_2_target_change |
| `[AC28]` | cam_track_ch1_target_sum |
| `[AC2C]` | cam_track_ch1_upper_limit |
| `[AC30]` | cam_track_ch1_lower_limit |
| `[AC60]` | cam_track_mon_steady_count |
| `[AC65]` | p0500_bad_passes |
| `[AC66]` | p0500_good_passes |
| `[AC6C]` | leak_test_pressure |
| `[AC70]` | leak_pressure_smoothed |
| `[AC74]` | leak_pressure_lowest |
| `[AC78]` | leak_pressure_highest |
| `[AC7C]` | leak_test_zero |
| `[AC84]` | leak_hole_pressure_1 |
| `[AC94]` | leak_tank_pressure_lowest |
| `[ACA0]` | leak_limit_any |
| `[ACA4]` | leak_test_small_large_line |
| `[ACA8]` | leak_test_reference |
| `[ACAC]` | leak_test_purge_share |
| `[ACB4]` | scan_leak_purge_start_pressure |
| `[ACBC]` | leak_test_large_limit |
| `[ACC0]` | leak_test_coldest |
| `[ACC4]` | leak_test_time_s |
| `[ACC6]` | leak_step_passes |
| `[ACCE]` | leak_test_step_passes |
| `[ACF8]` | leak_step_passes_last |
| `[ACFA]` | leak_give_up_passes |
| `[ACFC]` | leak_wake_again_passes |
| `[ACFE]` | leak_early_vacuum_count |
| `[AD00]` | scan_leak_drive_passes |
| `[AD03]` | leak_force_switch_last |
| `[AD14]` | p2419_good_passes_line |
| `[AD16]` | p2419_bad_passes_line |
| `[AD18]` | p2420_good_passes_line |
| `[AD1A]` | p2420_bad_passes_line |
| `[AD1C]` | p2401_good_passes_line |
| `[AD1E]` | p2401_bad_passes_line |
| `[AD20]` | p2402_good_passes_line |
| `[AD22]` | p2402_bad_passes_line |
| `[AD24]` | p0452_good_passes_line |
| `[AD26]` | p0452_bad_passes_line |
| `[AD28]` | p0453_good_passes_line |
| `[AD2A]` | p0453_bad_passes_line |
| `[AD48]` | engine_lamp_passes_left |
| `[AE06]` | service_lamp_fast_passes |
| `[AE10]` | monitor_gate_holdoff |
| `[AF4E]` | service_lamp_heater_passes |
| `[AF8D]` | scan_id_2f_fuel_level |
| `[AFB0]` | scan_load_density_factor |
| `[AFB8]` | scan_load_full_air |
| `[AFE0]` | scan_front_sensor_volts |
| `[AFE8]` | scan_fuel_level_passes |
