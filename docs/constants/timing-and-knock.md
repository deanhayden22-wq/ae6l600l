# Numbers no definition names: Timing and knock

296 single numbers read by the code at `0x040000`..`0x046FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow; "or ?" at the end: on another path something else is stored there.
* "[cell] = **it**" can be a store or the question "is it equal?"; both are written alike.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
**What stands out**

* **The tune changed one of these numbers:** `0x0D29C4`, 0 in stock and 438 in 20.19c/e, the timing integrator's window B (item 111).
* **Knock limits outside the definition file:**
  * Knock correction (FBKC) works from 60 °C coolant (`0x0D2E08`), not at sudden load changes over 0.1 (`0x0D2E10`, `0x0D2E14`).
  * With a knock sensor fault it is fixed at -5° (`0x0D2DC4`, `0x0D2DD4`).
  * IAM or fine learning: `0x0D2EEC`..`0x0D2F08`. A change to IAM learning needs a knock advance of at least 3.8° and a learned fine correction of more than 40 % of it; IAM has its own band 0.31 to 0.69.
  * The IAM step halves on each change of direction. At 0.0625 or less (`0x0D2EE8`), or after 2 steps with IAM at its end (0 or 1) (`0x0D29A7`), fine learning takes over.
  * The fine correction cell changes only 50 rpm and 0.02 load past a border (`0x0D2F24`, `0x0D2F38`).
* **Left at the stock step sizes, and without effect:** `0x0D2F54`..`0x0D2F60` and `0x0D2F68` (0.35, 1.4, 2.8). They go to `[8290]`, which is multiplied by a table of zeros.
* **`0x0D2F64` = 2.8** is a bigger fine correction step for very strong knock. The level for it is 1000 and cannot be reached (item 411).
* **Timing test for knock** (`0x0D2DEC`..`0x0D2EB8`): nearly all zero, not in use.
* **Idle:** cylinder balance by timing is limited to -4.5° to +4° (`0x0D2CC8`, `0x0D2CCC`), under 1000 rpm and load 0.5.
<!-- notes -->

| Address | Name | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|---|
| `0x0CC21C` | exhaust_hot_exhaust_temp_estimate_slow_limit_1 | f32 | 10000 | same | **it** > [79A8] | `0x0457F4` exhaust_hot_check |
| `0x0CC220` | exhaust_hot_exhaust_temp_estimate_slow_limit_2 | f32 | 10000 | same | **it** > [79A8] | `0x0457F4` exhaust_hot_check |
| `0x0D297B` | cold_start_retard_limit_high | u8 | 255 | same | **it** = -1 | `0x0410D4` cold_start_retard_ramp |
| `0x0D297C` | timing_integrator_bound_factors_limit | u8 | 90 | same | **it** = 90 | `0x040AF6` timing_integrator_bound_factors |
| `0x0D297D` | cold_start_retard_limit_low | u8 | 0 | same | **it** = -1 | `0x0410D4` cold_start_retard_ramp |
| `0x0D297E` | ol_timing_retard_ramp_counter_limit | u8 | 1 | same | ([801F] + 1) >= **it** | `0x0415B8` ol_timing_retard_ramp_step |
| `0x0D297F` | ol_timing_retard_ramp_limit | u8 | 90 | same | **it** = 90 | `0x0415B8` ol_timing_retard_ramp_step |
| `0x0D2980` | cut_exit_retard_calls | u8 | 1 | same | [8033] = **it** | `0x041BE4` cut_exit_retard_calc |
| `0x0D2981` | cut_exit_retard_cut_exit_count_a_value | u8 | 0 | same | [8032] = **it** | `0x041BE4` cut_exit_retard_calc |
| `0x0D2982` | cut_exit_gearbox_byte_limit | u8 | 4 | same | [5E94] >= **it** | `0x041BE4` cut_exit_retard_calc |
| `0x0D2983` | gearbox_timing_retard_limit | u8 | 170 | same | **it** = -86 | `0x041E00` gearbox_timing_retard_update |
| `0x0D2984` | tip_in_timing_factor_tip_in_allowed_passes_limit | u8 | 32 | same | [807E] >= **it** | `0x04248C` tip_in_timing_factor_calc |
| `0x0D2985` | idle_balance_timing_gate_value | u8 | 255 | same | [8099] = **it** | `0x042A78` idle_balance_timing_gate |
| `0x0D2986` | timing_learned_advance_term_low_target_calls_limit | u8 | 38 | same | [80C0] > **it** | `0x042F48` timing_learned_advance_term_update |
| `0x0D2987` | timing_term_one_call_calls_since_rise_limit_1 | u8 | 0 | same | [80C8] >= **it** | `0x0431B0` timing_term_one_call_update |
| `0x0D2988` | timing_term_one_call_calls_since_rise_limit_2 | u8 | 0 | same | [80C8] > **it** | `0x0431B0` timing_term_one_call_update |
| `0x0D2989` | knock_gain_range_select_knock_slot_limit | u8 | 4 | same | ([81AC] + 2) >= **it** | `0x043B7C` knock_gain_range_select |
| `0x0D298A` | knock_gain_range_select_margin | u8 | 55 | same | (**it** + 224) > (? + ?)<br>a cell = **it** or 0 | `0x043B7C` knock_gain_range_select |
| `0x0D298B` | knock_detector_limit | u8 | 255 | same | **it** = 0 | `0x043782` knock_detector |
| `0x0D2994` | knock_gain_range_select_limit | u8 | 255 | same | **it** = -1<br>[81B1] = ? | `0x043B7C` knock_gain_range_select |
| `0x0D2995` | fbkc_knock_passes_since_cl_ol_limit | u8 | 0 | same | [822C] >= **it** | `0x04438C` fbkc_calc |
| `0x0D2996` | knock_probe_window_count_knock_probe_count_b_limit | u8 | 0 | same | [822B] >= **it** | `0x044834` knock_probe_window_count |
| `0x0D2997` | fbkc_step_limit_1 | u8 | 90 | same | **it** = 90 | `0x0448F4` fbkc_step_permit |
| `0x0D2998` | fbkc_step_knock_passes_since_cl_ol_limit | u8 | 38 | same | [822C] >= **it** | `0x0448F4` fbkc_step_permit |
| `0x0D2999` | fbkc_step_cnt_pos_limit | u8 | 63 | same | [8249] >= **it** | `0x0448F4` fbkc_step_permit |
| `0x0D299A` | fbkc_step_limit_2 | u8 | 0 | same | **it** = 90 | `0x0448F4` fbkc_step_permit |
| `0x0D299B` | knock_probe_mode_select_limit_1 | u8 | 0 | same | **it** = 0 | `0x044E04` knock_probe_mode_select |
| `0x0D299C` | knock_probe_mode_select_limit_2 | u8 | 35 | same | ? >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D299D` | knock_probe_mode_select_knock_probe_down_count_limit | u8 | 0 | same | [822F] >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D299E` | knock_probe_mode_select_knock_probe_reset_count_limit | u8 | 0 | same | [8230] >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D299F` | knock_probe_mode_select_limit_3 | u8 | 255 | same | ? >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D29A0` | knock_probe_mode_select_knock_probe_up_count_limit | u8 | 0 | same | [822E] >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D29A1` | knock_probe_weight_knock_probe_ramp_count_limit | u8 | 0 | same | [8231] >= **it** | `0x0450AE` knock_probe_weight_ramp |
| `0x0D29A2` | knock_probe_holdoff_knock_passes_since_cl_ol_limit | u8 | 13 | same | [822C] >= **it** | `0x0455E6` knock_probe_holdoff_check |
| `0x0D29A3` | knock_probe_factor_knock_probe_ramp_gate_value_1 | u8 | 255 | same | [8232] = **it** | `0x045670` knock_probe_factor_ramp |
| `0x0D29A4` | knock_probe_factor_knock_probe_ramp_gate_value_2 | u8 | 255 | same | [8232] = **it** | `0x045670` knock_probe_factor_ramp |
| `0x0D29A5` | knock_probe_iam_trigger_limit | u8 | 0 | same | **it** = -86 | `0x045BBC` knock_probe_iam_trigger |
| `0x0D29A6` | knock_probe_iam_trigger_knock_probe_count_a_limit | u8 | 0 | same | [822A] >= **it** | `0x045BBC` knock_probe_iam_trigger |
| `0x0D29A7` | iam_or_fine_after_iam_steps_at_end_limit | u8 | 2 | same | [8276] >= **it** | `0x045F68` iam_or_fine_after_step |
| `0x0D29A8` | flkc_raised_cell_count_flkc_cells_raised_limit | u8 | 4 | same | [8299] >= **it** | `0x04687A` flkc_raised_cell_count |
| `0x0D29B4` | idle_speed_timing_run_passes_limit | u16 | 0 | same | [67EC] > **it** | `0x040528` idle_speed_timing_calc |
| `0x0D29B6` | cold_start_retard_run_passes_limit_1 | u16 | 375 | same | [67EC] >= **it** | `0x0410D4` cold_start_retard_ramp |
| `0x0D29B8` | cold_start_retard_run_passes_limit_2 | u16 | 0 | same | [67EC] >= **it** | `0x0410D4` cold_start_retard_ramp |
| `0x0D29BA` | cold_start_retard_run_passes_limit_3 | u16 | 0 | same | [67EC] >= **it** | `0x0410D4` cold_start_retard_ramp |
| `0x0D29BC` | timing_integrator_bound_factors_run_passes_limit_1 | u16 | 65535 | same | [67EC] >= **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29BE` | timing_integrator_bound_factors_timing_int_since_cruise_limit | u16 | 0 | same | [7FF8] > **it**<br>[7FFC] > **it**<br>[7FE4] > **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29C0` | timing_integrator_bound_factors_cold_retard_idle_state_limit | u16 | 0 | same | [7FE6] > **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29C2` | cold_retard_window_passes_since_neutral_came_in_limit | u16 | 0 | same | [7FE8] >= **it** | `0x040A9C` cold_retard_window_check |
| `0x0D29C4` | cold_retard_window_cold_retard_window_b_passes_limit | u16 | 0 | **438** | [7FEA] >= **it** | `0x040A9C` cold_retard_window_check |
| `0x0D29C6` | timing_integrator_bound_factors_run_passes_limit_2 | u16 | 65535 | same | [67EC] >= **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29C8` | cut_exit_retard_mode_knock_adv_wait_a_limit | u16 | 0 | same | [802E] >= **it** | `0x041A7E` cut_exit_retard_mode |
| `0x0D29CA` | cut_exit_retard_mode_knock_adv_wait_b_limit | u16 | 0 | same | [8030] >= **it** | `0x041A7E` cut_exit_retard_mode |
| `0x0D29CC` | gearbox_timing_retard_gearbox_retard_passes_limit | u16 | 125 | same | [8048] >= **it** | `0x041E00` gearbox_timing_retard_update |
| `0x0D29CE` | tipin_pull_window_tipin_window_passes_a_limit | u16 | 88 | same | [807A] > **it**<br>**it** = -1 | `0x041EEE` tipin_pull_window_check |
| `0x0D29D0` | tipin_pull_window_tipin_window_passes_b_limit | u16 | 0 | same | [807C] > **it** | `0x041EEE` tipin_pull_window_check |
| `0x0D29D2` | tipin_pull_window_limit | u16 | 38 | same | **it** = -1<br>[5E74] >= **it** | `0x041EEE` tipin_pull_window_check |
| `0x0D29D4` | base_timing_map_blend_calls_since_bit1_rose_limit | u16 | 88 | same | [7F60] > **it**<br>(? + 1) = 1<br>[8078] >= **it** | `0x04004A` base_timing_map_blend<br>`0x042368` enable_bit_owner |
| `0x0D29D6` | enable_bit_owner_tipin_pull_passes_limit | u16 | 25 | same | [8076] >= **it** | `0x042368` enable_bit_owner |
| `0x0D29D8` | idle_balance_timing_gate_boot2_commands_open_limit | u16 | 625 | same | [80AC] > **it** | `0x042A78` idle_balance_timing_gate |
| `0x0D29DA` | timing_request_reset_one_call_timing_passes_since_limit | u16 | 0 | same | [80D8] >= **it** | `0x04322A` timing_request_reset |
| `0x0D29DC` | knock_detector_run_passes_limit | u16 | 250 | same | [67EC] >= **it** | `0x043782` knock_detector |
| `0x0D29E0` | fbkc_step_cnt_set_limit | u16 | 13 | same | [8240] > **it** | `0x0448F4` fbkc_step_permit |
| `0x0D29E2` | knock_probe_weight_knock_probe_passes_limit | u16 | 255 | same | ([8242] + 1) >= **it**<br>([8244] + 1) >= **it** | `0x0450AE` knock_probe_weight_ramp |
| `0x0D29E4` | knock_probe_weight_knock_probe_pedal_count_limit | u16 | 65535 | same | [8226] >= **it** | `0x0450AE` knock_probe_weight_ramp |
| `0x0D29E6` | knock_probe_retard_knock_probe_passes_limit | u16 | 255 | same | [8246] >= **it** | `0x045354` knock_probe_retard_ramp |
| `0x0D29E8` | knock_probe_retard_knock_probe_pedal_count_limit_1 | u16 | 200 | same | [8226] >= **it** or 200 | `0x045354` knock_probe_retard_ramp |
| `0x0D29EA` | knock_probe_retard_knock_probe_pedal_count_limit_2 | u16 | 200 | same | [8226] >= 200 or **it** | `0x045354` knock_probe_retard_ramp |
| `0x0D29EC` | knock_probe_retard_limit | u16 | 0 | same | ? >= **it** | `0x045354` knock_probe_retard_ramp |
| `0x0D29F0` | flkc_alternate_step_flag_flkc_steps_in_large_step_limit | u16 | 0 | same | [8296] >= **it** | `0x0469A4` flkc_alternate_step_flag |
| `0x0D2A0C` | cal_Map_Switching_Requested_Torque_Ratio_Threshold | f32 | 0.879806 | same | **it** > [62F8] | `0x04346E` low_pulse_timing_count_step |
| `0x0D2A1C` | cal_Map_Switching_IAT_Threshold | f32 | 80 | same | **it** > [6350] | `0x04346E` low_pulse_timing_count_step |
| `0x0D2AE8` | cal_Timing_Blend_Lookup_Input_Threshold | f32 | 10 | same | [7F20] = **it** | `0x0402D6` coast_timing_start |
| `0x0D2B08` | cal_Timing_Blend_Correction_Threshold | f32 | 44 | same | **it** > ([7F5C] - [7F58]) | `0x04004A` base_timing_map_blend |
| `0x0D2B0C` | cal_Timing_Blend_Half_Ratio_Map_Ratio_E42 | f32 | 0.5 | same | [7F48] = (([7F5C] + [7F58]) * 0.5) or smooth([7F58], [7F48], **it**) or ? | `0x04004A` base_timing_map_blend |
| `0x0D2B10` | delayed_map_rpm_limit_zero | f32 | 0 | same | 6000 or **it** > [6624] | `0x04004A` base_timing_map_blend |
| `0x0D2B14` | cal_Timing_Blend_RPM_Limit | f32 | 6000 | same | **it** or 0 > [6624] | `0x04004A` base_timing_map_blend |
| `0x0D2B20` | idle_speed_timing_idle_speed_target_final_margin | f32 | 0 | same | ([895C] + **it**) > [6624] | `0x040528` idle_speed_timing_calc |
| `0x0D2B28` | idle_speed_timing_rpm_limit_1 | f32 | 2300 | same | [6624] > **it** | `0x040528` idle_speed_timing_calc |
| `0x0D2B2C` | idle_speed_timing_limit_low | f32 | 14 | same | **it** > [65FC] | `0x040528` idle_speed_timing_calc |
| `0x0D2B30` | idle_speed_timing_limit_high | f32 | 20 | same | **it** > [65FC] | `0x040528` idle_speed_timing_calc |
| `0x0D2B34` | idle_speed_timing_rpm_limit_2 | f32 | 300 | same | [6624] > **it** | `0x040528` idle_speed_timing_calc |
| `0x0D2B38` | idle_speed_timing_rpm_limit_3 | f32 | 400 | same | [6624] > **it** | `0x040528` idle_speed_timing_calc |
| `0x0D2B3C` | idle_speed_timing_idle_speed_timing_low_band_margin | f32 | 195 | same | ([7F88] + **it**) > [7F84] | `0x040528` idle_speed_timing_calc |
| `0x0D2B40` | idle_speed_timing_rpm_minus_idle_target_timing_limit_low | f32 | -200 | same | [7F84] > **it** | `0x040528` idle_speed_timing_calc |
| `0x0D2B44` | idle_speed_timing_rpm_minus_idle_target_timing_limit_high | f32 | -199 | same | [7F84] > **it** | `0x040528` idle_speed_timing_calc |
| `0x0D2B48` | idle_speed_timing_idle_rpm_error_abs_limit | f32 | 2000 | same | **it** > [7F90] | `0x040528` idle_speed_timing_calc |
| `0x0D2B4C` | cold_start_retard_speed_limit_1 | f32 | 510 | same | **it** > [65FC] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B50` | cold_start_retard_idle_speed_target_final_margin_1 | f32 | 100 | same | ([895C] + **it**) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B54` | cold_start_retard_rpm_change_limit | f32 | 4.68 | same | **it** > [6634] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B58` | cold_start_retard_idle_speed_target_final_margin_2 | f32 | 0 | same | ([895C] + **it**) or ([895C] + (**it** or 0)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B5C` | cold_start_retard_idle_speed_target_final_limit_1 | f32 | 0 | same | ([895C] + 0) or ([895C] + (0 or **it**)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B60` | cold_start_retard_idle_speed_target_final_margin_3 | f32 | -100 | same | ([895C] + **it**) or ([895C] + (**it** or -100)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B64` | cold_start_retard_idle_speed_target_final_limit_2 | f32 | -100 | same | ([895C] + -100) or ([895C] + (-100 or **it**)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B7C` | cold_start_retard_idle_speed_target_final_margin_4 | f32 | 7000 | same | ([895C] + **it**) or ([895C] + (**it** or 7000)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B80` | cold_start_retard_idle_speed_target_final_limit_3 | f32 | 7000 | same | ([895C] + 7000) or ([895C] + (7000 or **it**)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2B84` | timing_integrator_bound_factors_cold_retard_cruise_factor_smoothing_1 | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B88` | timing_integrator_bound_factors_cold_retard_cruise_factor_smoothing_2 | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B8C` | timing_integrator_bound_factors_cold_retard_cruise_factor_smoothing_3 | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B90` | timing_integrator_bound_factors_cold_retard_cruise_factor_smoothing_4 | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B9C` | cold_retard_upper_limit_integ_hi_factor | f32 | 0 | same | [7FC0] = ((((([7FB8] * [7FB0]) * [7FC4]) * [7FD4]) * 0.01) * **it**) or ? | `0x041030` cold_retard_upper_limit |
| `0x0D2BA0` | cold_start_retard_idle_speed_target_final_limit_4 | f32 | -300 | same | ([895C] + -200) or ([895C] + (-200 or **it**)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BA4` | cold_start_retard_idle_speed_target_final_limit_5 | f32 | -100 | same | ([895C] + -100) or ([895C] + (-100 or **it**)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BA8` | cold_start_retard_speed_limit_2 | f32 | 510 | same | **it** > [65FC] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BAC` | cold_start_retard_step_down_1 | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BB0` | cold_start_retard_step_down_2 | f32 | 0.7 | same | ([7FBC] - **it**) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BB4` | cold_start_retard_step_down_3 | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BB8` | cold_start_retard_step_down_4 | f32 | 1 | same | ([7FBC] - **it**)<br>limit(([7FBC] - 1) or ([7FBC] - **it**), 0 to [7FC0]) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BBC` | cold_start_retard_idle_speed_target_final_margin_5 | f32 | -200 | same | ([895C] + **it**) or ([895C] + (**it** or -300)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BC0` | cold_start_retard_idle_speed_target_final_margin_6 | f32 | -100 | same | ([895C] + **it**) or ([895C] + (**it** or -100)) > [6624] | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BC4` | cold_start_retard_step_down_5 | f32 | 1 | same | [7FBC] = limit(([7FBC] - **it**), 0 to [7FC0]) or ? | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BC8` | cold_start_retard_step_down_6 | f32 | 0.7 | same | ([7FBC] - **it**) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BCC` | cold_start_retard_step_down_7 | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BD0` | cold_start_retard_step_down_8 | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BD4` | cold_start_retard_step_down_9 | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` cold_start_retard_ramp |
| `0x0D2BDC` | timing_integrator_bound_factors_timing_int_bound_2_step_down | f32 | -160 | same | [7FC8] = ([6210] - **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BE0` | timing_integrator_bound_factors_timing_int_bound_2_last_smoothing | f32 | 1 | same | [7FCC] = max(smooth([7FC8], [7FCC], **it**), 0) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BE4` | timing_integrator_bound_factors_timing_int_bound_2_limit | f32 | -1000 | same | [7FC8] > **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BE8` | timing_integrator_bound_factors_cold_retard_pressure_sensor_smoothing | f32 | 1 | same | [7FD4] = smooth([7FD0], [7FD4], **it**)<br>returns smooth([7FD0], [7FD4], **it**) or table 0ADDCC | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BEC` | timing_integrator_bound_factors_speed_limit | f32 | 1000 | same | **it** > [65FC] | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BF0` | ramp_8000_speed_min | f32 | 4 | same | **it** > [65FC] | `0x0415B8` ol_timing_retard_ramp_step |
| `0x0D2BF4` | ramp_8000_step_up | f32 | 0.7 | same | ([8004] + **it**)<br>min(([8004] + **it**), ((([8018] * table 0AE488) * table 0ADDE0) * [8008])) | `0x0415B8` ol_timing_retard_ramp_step |
| `0x0D2BF8` | ramp_8000_step_down | f32 | 0.02 | same | ([8004] - (0.02 or **it**))<br>max(([8004] - 0.02) or ([8004] - (0.02 or **it**)), 0) | `0x0415B8` ol_timing_retard_ramp_step |
| `0x0D2BFC` | ol_timing_retard_ramp_step_up | f32 | 0.7 | same | ([8004] + **it**)<br>min(([8004] + **it**), (([8018] * table 0AE4DC) * table 0ADDF4)) | `0x0415B8` ol_timing_retard_ramp_step |
| `0x0D2C00` | ol_timing_retard_ramp_step_down | f32 | 0.02 | same | ([8004] - (**it** or 0.02))<br>max(([8004] - **it**) or ([8004] - (**it** or 0.02)), 0) | `0x0415B8` ol_timing_retard_ramp_step |
| `0x0D2C04` | enrich_timing_factor_enrichment_for_timing_held_step_down | f32 | 0.003 | same | [800C] = max(([800C] - **it**), [8010]) | `0x0418AC` enrich_timing_factor |
| `0x0D2C08` | cut_exit_retard_rpm_rate_limit | f32 | -20 | same | **it** > [6634] | `0x041BE4` cut_exit_retard_calc |
| `0x0D2C0C` | cut_exit_retard_rpm_gate_zero | f32 | 0 | same | **it** > [6624] | `0x041BE4` cut_exit_retard_calc |
| `0x0D2C10` | cut_exit_retard_cut_exit_retard_state_step_up | f32 | 0.7 | same | [8020] = min((([8020] + **it**) * 1), 0) or ? | `0x041BE4` cut_exit_retard_calc |
| `0x0D2C14` | cut_exit_retard_cut_exit_retard_state_factor | f32 | 1 | same | [8020] = min((([8020] + 0.7) * **it**), 0) or ? | `0x041BE4` cut_exit_retard_calc |
| `0x0D2C18` | overrun_term_gate_coolant_limit | f32 | 200 | same | [6350] > **it** | `0x041A02` overrun_term_gate |
| `0x0D2C1C` | overrun_term_gate_load_limit | f32 | 0 | same | **it** > [63F8] | `0x041A02` overrun_term_gate |
| `0x0D2C20` | overrun_term_gate_rpm_limit | f32 | 0 | same | **it** > [6624] | `0x041A02` overrun_term_gate |
| `0x0D2C24` | cut_exit_retard_mode_rear_o2_volts_limit | f32 | 0 | same | **it** > [43FC] | `0x041A7E` cut_exit_retard_mode |
| `0x0D2C28` | mode_8024_value_zero | f32 | 0 | same | [8024] = **it** | `0x041A7E` cut_exit_retard_mode |
| `0x0D2C2C` | tipin_pull_window_rpm_limit_1 | f32 | 600 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_check |
| `0x0D2C30` | tipin_pull_window_rpm_limit_2 | f32 | 600 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_check |
| `0x0D2C34` | tipin_pull_window_rpm_limit_3 | f32 | 6000 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_check |
| `0x0D2C38` | tipin_pull_window_rpm_limit_4 | f32 | 6000 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_check |
| `0x0D2C3C` | tipin_pull_window_speed_margin_1 | f32 | 2 | same | hysteresis([65FC], 4, (4 - **it**)) = 1 | `0x041EEE` tipin_pull_window_check |
| `0x0D2C40` | tipin_pull_window_speed_margin_2 | f32 | 2 | same | hysteresis([65FC], 4, (4 - **it**)) = 1 | `0x041EEE` tipin_pull_window_check |
| `0x0D2C44` | tipin_pull_window_speed_margin_3 | f32 | 4 | same | hysteresis([65FC], **it**, (**it** - 2)) = 1 | `0x041EEE` tipin_pull_window_check |
| `0x0D2C48` | tipin_pull_window_speed_margin_4 | f32 | 4 | same | hysteresis([65FC], **it**, (**it** - 2)) = 1 | `0x041EEE` tipin_pull_window_check |
| `0x0D2C4C` | tipin_pull_window_speed_limit_1 | f32 | 200 | same | [65FC] > **it** | `0x041EEE` tipin_pull_window_check |
| `0x0D2C50` | tipin_pull_window_speed_limit_2 | f32 | 200 | same | [65FC] > **it** | `0x041EEE` tipin_pull_window_check |
| `0x0D2C54` | tipin_pull_window_coolant_limit_high | f32 | 40 | same | **it** > [6350] | `0x041EEE` tipin_pull_window_check |
| `0x0D2C58` | tipin_pull_window_coolant_limit_low | f32 | 0 | same | **it** > [6350] | `0x041EEE` tipin_pull_window_check |
| `0x0D2C5C` | tipin_pull_window_transient_airpressure_factor_limit | f32 | 1.25 | same | [73E8] > **it** | `0x041EEE` tipin_pull_window_check |
| `0x0D2C60` | enable_bit_owner_plate_airflow_margin_1 | f32 | 0.537 | same | hysteresis([62F4], 1.56, (1.56 - **it**)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C64` | enable_bit_owner_plate_airflow_margin_2 | f32 | 0.537 | same | hysteresis([62F4], 1.56, (1.56 - **it**)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C68` | enable_bit_owner_plate_airflow_margin_3 | f32 | 1.56 | same | hysteresis([62F4], **it**, (**it** - 0.537)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C6C` | enable_bit_owner_plate_airflow_margin_4 | f32 | 1.56 | same | hysteresis([62F4], **it**, (**it** - 0.537)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C70` | tipin_pull_speed_compare_rpm_for_pull_lag_limit | f32 | 3000 | same | **it** > [8050] | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C74` | tipin_pull_speed_compare_pull_lag_value_1 | f32 | 0.4 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C78` | tipin_pull_speed_compare_pull_lag_value_2 | f32 | 0.2 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C7C` | tipin_pull_speed_compare_pull_lag_value_3 | f32 | 0.2 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C80` | tipin_pull_speed_compare_pull_lag_value_4 | f32 | 0.2 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C84` | tipin_pull_speed_compare_engine_speed_lagged_margin | f32 | 20 | same | (([804C] + [8054]) - **it**) > [6624]<br>hysteresis([6624], ([804C] + [8054]), **it**) = 1 | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C88` | tipin_pull_speed_compare_pull_lag_band_value_high | f32 | 50 | same | [8054] = **it** | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C8C` | tipin_pull_speed_compare_pull_lag_band_value_low | f32 | 22 | same | [8054] = **it** | `0x04209A` tipin_pull_speed_compare |
| `0x0D2C90` | tip_in_pull_run_tip_in_timing_pull_value | f32 | 0 | same | [805C] = **it** | `0x042506` tip_in_pull_run |
| `0x0D2C94` | tip_in_pull_run_rpm_limit | f32 | 3000 | same | **it** > [6624] | `0x042506` tip_in_pull_run |
| `0x0D2C98` | tip_in_timing_factor_tip_in_pull_factor_one_value_1 | f32 | 1 | same | [8068] = **it** or 1 | `0x04248C` tip_in_timing_factor_calc |
| `0x0D2CA0` | tip_in_timing_factor_tip_in_pull_factor_one_value_3 | f32 | 1 | same | [8068] = **it** or 1 | `0x04248C` tip_in_timing_factor_calc |
| `0x0D2CA8` | timing_pull_let_down_timing_pull_high_input_value | f32 | 0 | same | [8084] = **it** | `0x042A32` timing_pull_let_down |
| `0x0D2CAC` | timing_pull_let_down_timing_pull_high_input_step_down | f32 | 10 | same | [8084] = max(([8084] - **it**), 0) | `0x042A32` timing_pull_let_down |
| `0x0D2CB0` | idle_balance_timing_rpm_max | f32 | 850 | same | **it** > [6624] | `0x042A78` idle_balance_timing_gate |
| `0x0D2CB4` | idle_balance_timing_rpm_error_max | f32 | 300 | same | **it** > \|[895C] - [6624]\| | `0x042A78` idle_balance_timing_gate |
| `0x0D2CB8` | idle_balance_timing_coolant_min | f32 | 75 | same | **it** > [6350] | `0x042A78` idle_balance_timing_gate |
| `0x0D2CBC` | idle_balance_timing_kept_share | f32 | 0.75 | same | a cell = (? * **it**) | `0x042B90` idle_balance_timing_trims |
| `0x0D2CC0` | idle_balance_timing_start_rpm_limit | f32 | 1000 | same | **it** > [6624] | `0x042D20` idle_balance_timing_start |
| `0x0D2CC4` | idle_balance_timing_start_load_limit | f32 | 0.5 | same | **it** > [63F8] | `0x042D20` idle_balance_timing_start |
| `0x0D2CC8` | idle_balance_timing_min | f32 | -4.5 | same | [8088] = limit([320C], **it** to 4) or ? | `0x042D54` idle_balance_timing_update |
| `0x0D2CCC` | idle_balance_timing_max | f32 | 4 | same | [8088] = limit([320C], -4.5 to **it**) or ? | `0x042D54` idle_balance_timing_update |
| `0x0D2CD0` | settling_timing_term_timing_term_settles_at_zero_step_down | f32 | 0.5 | same | [80B4] = max(([80B4] - **it**), table 0AE514) or ?<br>returns max(([80B4] - **it**), table 0AE514) or ? | `0x042ED8` settling_timing_term |
| `0x0D2CD4` | term_80B4_step_up | f32 | 0.01 | same | ([80B4] + **it**)<br>min(([80B4] + **it**), 0) | `0x042ED8` settling_timing_term |
| `0x0D2CDC` | timing_learned_advance_term_step_up | f32 | 1 | same | min(([80B8] + **it**), (min(([8258] - [8260]), 1) + [80BC]))<br>([80B8] + **it**) | `0x042F48` timing_learned_advance_term_update |
| `0x0D2CE0` | learned_advance_80B8_step | f32 | 0.1 | same | [322C] = limit(max(([80B8] - **it**), 0), 0 to 3) or ?<br>[80B8] = max(([80B8] - **it**), 0) or [322C] or ? | `0x042F48` timing_learned_advance_term_update |
| `0x0D2CE4` | learned_advance_80B8_step_B | f32 | 0.1 | same | max(([80B8] - **it**), 0)<br>([80B8] - **it**) | `0x042F48` timing_learned_advance_term_update |
| `0x0D2CE8` | timing_learned_advance_term_learned_advance_kept_floor | f32 | 0 | same | [322C] = limit(max(([80B8] - 0.1), 0), **it** to 3) or ? | `0x042F48` timing_learned_advance_term_update |
| `0x0D2CEC` | timing_learned_advance_term_learned_advance_kept_ceiling | f32 | 3 | same | [322C] = limit(max(([80B8] - 0.1), 0), 0 to **it**) or ? | `0x042F48` timing_learned_advance_term_update |
| `0x0D2CF0` | learned_advance_reset_learned_advance_kept_value | f32 | 0.5 | same | [322C] = **it** | `0x04304A` learned_advance_reset |
| `0x0D2CF8` | timing_term_one_call_arm_plate_airflow_limit | f32 | 0 | same | **it** > [62F4] | `0x0430DC` timing_term_one_call_arm_update |
| `0x0D2CFC` | timing_term_one_call_arm_pedal_percent_change_2_limit | f32 | 0 | same | **it** > [64E0] | `0x0430DC` timing_term_one_call_arm_update |
| `0x0D2D00` | timing_term_one_call_arm_coolant_limit | f32 | 200 | same | **it** > [6350] | `0x0430DC` timing_term_one_call_arm_update |
| `0x0D2D04` | timing_term_one_call_arm_rpm_limit | f32 | 0 | same | [6624] > **it** | `0x0430DC` timing_term_one_call_arm_update |
| `0x0D2D08` | timing_term_one_call_arm_throttle_plate_angle_limit | f32 | 0 | same | **it** > [62DC] | `0x0430DC` timing_term_one_call_arm_update |
| `0x0D2D0C` | timing_term_one_call_arm_load_limit | f32 | 0 | same | **it** > [63F8] | `0x0430DC` timing_term_one_call_arm_update |
| `0x0D2D10` | timing_term_one_call_timing_term_one_call_zero_step_up | f32 | 0 | same | [80C4] = min(([80C4] + **it**), 0)<br>returns min(([80C4] + **it**), 0) or table 0AE530 or ? | `0x0431B0` timing_term_one_call_update |
| `0x0D2D14` | timing_speed_deviation_timing_addend_speed_floor | f32 | -0.5 | same | [80DC] = limit(([80E0] + (? - ?) * -0.02), **it** to 0.5)<br>returns limit(([80E0] + (? - ?) * -0.02), **it** to 0.5) or ? | `0x043368` timing_speed_deviation_update |
| `0x0D2D18` | timing_speed_deviation_timing_addend_speed_ceiling | f32 | 0.5 | same | [80DC] = limit(([80E0] + (? - ?) * -0.02), -0.5 to **it**)<br>returns limit(([80E0] + (? - ?) * -0.02), -0.5 to **it**) or ? | `0x043368` timing_speed_deviation_update |
| `0x0D2D1C` | timing_speed_deviation_timing_addend_speed_factor | f32 | -0.02 | same | [80DC] = limit(([80E0] + (? - ?) * **it**), -0.5 to 0.5)<br>returns limit(([80E0] + (? - ?) * **it**), -0.5 to 0.5) or ? | `0x043368` timing_speed_deviation_update |
| `0x0D2D20` | low_pulse_timing_62F8_max | f32 | 100 | same | **it** > [62F8] | `0x04346E` low_pulse_timing_count_step |
| `0x0D2D24` | low_pulse_timing_count_speed_limit | f32 | 0 | same | **it** > [65FC] | `0x04346E` low_pulse_timing_count_step |
| `0x0D2D28` | low_pulse_timing_rpm_A | f32 | 10000 | same | **it** > [6624] | `0x04346E` low_pulse_timing_count_step |
| `0x0D2D2C` | low_pulse_timing_rpm_B | f32 | 10000 | same | **it** > [6624] | `0x04346E` low_pulse_timing_count_step |
| `0x0D2D30` | low_pulse_timing_zero_step_down | f32 | 0 | same | [80E8] = max(([80E8] - **it**), 0)<br>returns max(([80E8] - **it**), 0) or ? | `0x0434F2` low_pulse_timing_zero_calc |
| `0x0D2D34` | low_pulse_timing_zero_value | f32 | 0 | same | [80E8] = **it** | `0x0434F2` low_pulse_timing_zero_calc |
| `0x0D2D48` | per_gear_timing_multiplier | f32 | 0 | same | [80F0] = (**it** * [80F4]) or 0 | `0x04359C` timing_per_gear_term_update |
| `0x0D2D4C` | knock_estimator_reset_knock_window_a_value | f32 | 20 | same | [8124] = **it** | `0x043FE0` knock_estimator_reset |
| `0x0D2D50` | knock_estimator_reset_knock_window_b_value | f32 | 35 | same | [8128] = **it** | `0x043FE0` knock_estimator_reset |
| `0x0D2D54` | knock_gain_range_select_rpm_limit_1 | f32 | 12799.8 | same | **it** > [6624] | `0x043B7C` knock_gain_range_select |
| `0x0D2D58` | knock_gain_range_select_rpm_limit_2 | f32 | 12799.8 | same | **it** > [6624] | `0x043B7C` knock_gain_range_select |
| `0x0D2D5C` | knock_estimator_reset_knock_k_value | f32 | 3.6 | same | [812C] = **it** | `0x043FE0` knock_estimator_reset |
| `0x0D2D60` | knock_gain_set_knock_rpm_delta_1_limit | f32 | 80 | same | **it** > [8108] | `0x043D68` knock_gain_set |
| `0x0D2D64` | knock_gain_set_knock_rpm_delta_5_limit_1 | f32 | 100 | same | **it** > [810C] | `0x043D68` knock_gain_set |
| `0x0D2D68` | knock_gain_set_knock_offset_gain_value_high | f32 | 0.25 | same | [80FC] = 0.0625 or **it** | `0x043D68` knock_gain_set |
| `0x0D2D6C` | knock_gain_set_knock_offset_gain_value_low | f32 | 0.0625 | same | [80FC] = **it** or 0.25 | `0x043D68` knock_gain_set |
| `0x0D2D70` | knock_gain_set_knock_level_lag_k_value_high | f32 | 0.0625 | same | [8104] = 0.02 or **it** | `0x043D68` knock_gain_set |
| `0x0D2D74` | knock_gain_set_knock_level_lag_k_value_low | f32 | 0.02 | same | [8104] = **it** or 0.0625 | `0x043D68` knock_gain_set |
| `0x0D2D78` | knock_gain_set_knock_rpm_delta_5_limit_2 | f32 | 100 | same | **it** > [810C] | `0x043D68` knock_gain_set |
| `0x0D2D7C` | knock_gain_set_knock_spread_gain_ceiling | f32 | 0.125 | same | [8100] = min(((limit((([81C4] * [810C]) / 150), [81C0] to 1) * [81C8]) * [81CC]), **it**) or ? | `0x043D68` knock_gain_set |
| `0x0D2D80` | knock_gain_set_knock_spread_gain_divisor | f32 | 150 | same | [8100] = min(((limit((([81C4] * [810C]) / **it**), [81C0] to 1) * [81C8]) * [81CC]), 0.125) or ? | `0x043D68` knock_gain_set |
| `0x0D2D84` | knock_detector_knock_offset_margin | f32 | 8 | same | a cell = limit((? + -([8144] * [8100]) * (1 + 1)), table 0AE290 to (? + **it**)) or ? | `0x043782` knock_detector |
| `0x0D2D88` | knock_detector_knock_baseline_now_limit_1 | f32 | 50 | same | **it** > ([8148] + [812C] * [8150])<br>**it** > ([8148] + ([8130] * [812C]) * [8150])<br>[8154] = **it** or 359 or ([8148] + [812C] * [8150]) | `0x043782` knock_detector |
| `0x0D2D8C` | knock_detector_knock_baseline_now_limit_2 | f32 | 359 | same | ([8148] + [812C] * [8150]) > **it**<br>[8154] = 50 or **it** or ([8148] + [812C] * [8150]) | `0x043782` knock_detector |
| `0x0D2D90` | knock_detector_knock_baseline_now_limit_3 | f32 | 1000 | same | ([8148] + ([8130] * [812C]) * [8150]) > **it**<br>[8158] = 50 or **it** or ([8148] + ([8130] * [812C]) * [8150]) | `0x043782` knock_detector |
| `0x0D2D94` | knock_detector_knock_threshold_factor | f32 | 2 | same | a cell = (([8154] + [8150] * **it**) - ?) | `0x043782` knock_detector |
| `0x0D2DBC` | fbkc_front_o2_lambda_atm_comp_limit | f32 | 2 | same | [653C] > **it** | `0x04438C` fbkc_calc |
| `0x0D2DC0` | fbkc_step_up | f32 | 0.35 | same | [81F0] = min(([81F0] + **it**), 0) | `0x04438C` fbkc_calc |
| `0x0D2DC4` | fbkc_value_1 | f32 | -5 | same | [81F0] = **it** | `0x04438C` fbkc_calc |
| `0x0D2DD4` | fbkc_value_2 | f32 | -5 | same | [81F0] = **it** | `0x04438C` fbkc_calc |
| `0x0D2DDC` | fbkc_number | f32 | 1.4 | same | max(([81F0] - (0 or **it**)), -11.8)<br>([81F0] - (0 or **it**)) | `0x04438C` fbkc_calc |
| `0x0D2DE0` | fbkc_margin | f32 | 0 | same | 0 > ([81F0] + **it**)<br>[81F0] = 0 or ([81F0] + **it**) | `0x04438C` fbkc_calc |
| `0x0D2DE4` | fbkc_step_down_1 | f32 | 0 | same | [81F0] = max(([81F0] - **it**), -11.8) or ? | `0x04438C` fbkc_calc |
| `0x0D2DE8` | fbkc_step_down_2 | f32 | 0 | same | [81F0] = max(([81F0] - **it**), -11.8) or ? | `0x04438C` fbkc_calc |
| `0x0D2DEC` | knock_probe_window_count_rpm_limit_1 | f32 | 0 | same | **it** > [6624] | `0x044834` knock_probe_window_count |
| `0x0D2DF0` | knock_probe_window_count_rpm_limit_2 | f32 | 0 | same | **it** > [6624] | `0x044834` knock_probe_window_count |
| `0x0D2DF4` | knock_probe_window_count_load_limit_1 | f32 | 0 | same | **it** > [63F8] | `0x044834` knock_probe_window_count |
| `0x0D2DF8` | knock_probe_window_count_load_limit_2 | f32 | 0 | same | **it** > [63F8] | `0x044834` knock_probe_window_count |
| `0x0D2DFC` | knock_probe_window_count_load_minus_lag_limit_1 | f32 | 0 | same | **it** > [81F8] | `0x044834` knock_probe_window_count |
| `0x0D2E00` | knock_probe_window_count_load_minus_lag_limit_2 | f32 | 0 | same | **it** > [81F8] | `0x044834` knock_probe_window_count |
| `0x0D2E04` | knock_probe_window_count_knock_advance_max_blended_limit | f32 | 0 | same | **it** > [8258] | `0x044834` knock_probe_window_count |
| `0x0D2E08` | fbkc_coolant_from | f32 | 60 | same | **it** > [6350] | `0x0448F4` fbkc_step_permit |
| `0x0D2E0C` | fbkc_step_limit_3 | f32 | 0 | same | **it** > ? | `0x0448F4` fbkc_step_permit |
| `0x0D2E10` | fbkc_step_load_minus_lag_limit_low | f32 | -0.1 | same | **it** > [81F8] | `0x0448F4` fbkc_step_permit |
| `0x0D2E14` | fbkc_step_load_minus_lag_limit_high | f32 | 0.1 | same | **it** > [81F8] | `0x0448F4` fbkc_step_permit |
| `0x0D2E18` | load_lag_and_delta_smoothing | f32 | 0.03125 | same | [81F4] = smooth([63F8], [81F4], **it**)<br>returns smooth([63F8], [81F4], **it**) | `0x044DB0` load_lag_and_delta |
| `0x0D2E1C` | knock_probe_mode_select_coolant_limit_low | f32 | -40 | same | **it** > [6350] | `0x044E04` knock_probe_mode_select |
| `0x0D2E20` | knock_probe_mode_select_coolant_limit_high | f32 | -39 | same | **it** > [6350] | `0x044E04` knock_probe_mode_select |
| `0x0D2E24` | knock_probe_mode_select_lowest_iat_limit_low | f32 | 119 | same | **it** > [8210] | `0x044E04` knock_probe_mode_select |
| `0x0D2E28` | knock_probe_mode_select_lowest_iat_limit_high | f32 | 120 | same | **it** > [8210] | `0x044E04` knock_probe_mode_select |
| `0x0D2E2C` | knock_probe_mode_select_outside_pressure_limit | f32 | 900 | same | **it** > [6898]<br>(**it** + (1 + 1)) > [6898] | `0x044E04` knock_probe_mode_select |
| `0x0D2E30` | knock_probe_mode_select_iam_limit | f32 | 0 | same | **it** > [3234] | `0x044E04` knock_probe_mode_select |
| `0x0D2E34` | knock_probe_mode_select_limit_4 | f32 | 0 | same | **it** > ? | `0x044E04` knock_probe_mode_select |
| `0x0D2E38` | knock_probe_mode_select_limit_5 | f32 | -20 | same | **it** > ? | `0x044E04` knock_probe_mode_select |
| `0x0D2E3C` | knock_probe_mode_select_limit_6 | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E40` | knock_probe_mode_select_limit_7 | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E44` | knock_probe_mode_select_limit_8 | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E48` | knock_probe_mode_select_limit_9 | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E4C` | knock_probe_weight_rpm_limit_low | f32 | 8000 | same | **it** > [6624] | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E50` | knock_probe_weight_rpm_limit_high | f32 | 8100 | same | **it** > [6624] | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E54` | knock_probe_weight_load_limit_low | f32 | 3.8 | same | **it** > [63F8] | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E58` | knock_probe_weight_load_limit_high | f32 | 3.9 | same | **it** > [63F8] | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E5C` | knock_probe_weight_kc_gain_limit | f32 | 9 | same | **it** > [826C] | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E60` | knock_probe_weight_intake_air_temp_limit | f32 | 38 | same | **it** > [6364]<br>(**it** - 3) > [6364] | `0x0450AE` knock_probe_weight_ramp<br>`0x045572` knock_probe_iat_ramp |
| `0x0D2E64` | knock_probe_weight_manifold_pressure_limit | f32 | 950 | same | **it** > [620C] | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E68` | knock_probe_weight_knock_advance_max_degrees_limit | f32 | 0 | same | **it** > [825C] | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E6C` | knock_probe_weight_step_up | f32 | 0 | same | [8214] = min(([8214] + **it**), 1)<br>returns min(([8214] + **it**), 1) or max(([8214] - 0), 0) or ? | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E70` | knock_probe_weight_step_down_1 | f32 | 0 | same | [8214] = max(([8214] - **it**), 0)<br>returns min(([8214] + 0), 1) or max(([8214] - **it**), 0) or ? | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E74` | knock_probe_weight_step_down_2 | f32 | 0 | same | [8214] = max(([8214] - **it**), 0) | `0x0450AE` knock_probe_weight_ramp |
| `0x0D2E78` | knock_probe_pedal_counter_request_as_sport_pedal_limit | f32 | 85 | same | **it** > [8584] | `0x04530A` knock_probe_pedal_counter |
| `0x0D2E7C` | knock_probe_retard_knock_advance_extra_limit | f32 | 0 | same | **it** > [8268] | `0x045354` knock_probe_retard_ramp |
| `0x0D2E80` | knock_probe_retard_knock_probe_ramp_zero_margin_1 | f32 | 0 | same | (**it** + 0) > [8208]<br>[8208] = max(([8208] - **it**), 0)<br>returns table 0AE120 or max(([8208] - **it**), 0) or ? | `0x045354` knock_probe_retard_ramp |
| `0x0D2E84` | knock_probe_retard_knock_probe_ramp_zero_margin_2 | f32 | 0 | same | (0 + **it**) > [8208] | `0x045354` knock_probe_retard_ramp |
| `0x0D2E88` | knock_probe_retard_knock_probe_table_zero_limit | f32 | 0 | same | [8204] > **it** | `0x045354` knock_probe_retard_ramp |
| `0x0D2E8C` | knock_probe_retard_knock_probe_pedal_rpm_limit | f32 | 6000 | same | **it** > [820C] | `0x045354` knock_probe_retard_ramp |
| `0x0D2E90` | knock_probe_retard_knock_probe_ramp_zero_step_up | f32 | 0 | same | [8208] = min(([8208] + **it**), 1) | `0x045354` knock_probe_retard_ramp |
| `0x0D2E94` | knock_probe_iat_intake_air_temp_margin | f32 | 3 | same | (38 - **it**) > [6364] | `0x045572` knock_probe_iat_ramp |
| `0x0D2E98` | knock_probe_iat_knock_probe_iat_ramp_val_step_down | f32 | 0 | same | [8218] = max(([8218] - **it**), 0)<br>[8218] = min(([8218] + **it**), 1)<br>returns max(([8218] - **it**), 0) or min(([8218] + **it**), 1) or ? | `0x045572` knock_probe_iat_ramp |
| `0x0D2E9C` | knock_probe_holdoff_rpm_limit_1 | f32 | 1000 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_check |
| `0x0D2EA0` | knock_probe_holdoff_rpm_limit_2 | f32 | 1050 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_check |
| `0x0D2EA4` | knock_probe_holdoff_rpm_limit_3 | f32 | 7000 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_check |
| `0x0D2EA8` | knock_probe_holdoff_rpm_limit_4 | f32 | 7200 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_check |
| `0x0D2EAC` | knock_probe_holdoff_load_minus_lag_limit_low | f32 | -0.1 | same | **it** > [81F8] | `0x0455E6` knock_probe_holdoff_check |
| `0x0D2EB0` | knock_probe_holdoff_load_minus_lag_limit_high | f32 | 1 | same | **it** > [81F8] | `0x0455E6` knock_probe_holdoff_check |
| `0x0D2EB4` | knock_probe_factor_knock_probe_ramp_value_1 | f32 | 0 | same | [8220] = **it** | `0x045670` knock_probe_factor_ramp |
| `0x0D2EB8` | knock_probe_factor_knock_probe_ramp_value_2 | f32 | 0 | same | [8220] = **it** | `0x045670` knock_probe_factor_ramp |
| `0x0D2EE8` | iam_step_to_fine | f32 | 0.0625 | same | [323C] > **it** | `0x045F68` iam_or_fine_after_step |
| `0x0D2EEC` | knock_back_to_iam_learning_knock_advance_max_blended_limit | f32 | 3.8 | same | **it** > [8258] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EF0` | knock_back_to_iam_learning_flkc_correction_now_limit_high | f32 | 3.8 | same | **it** > [828C] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EF4` | knock_back_to_iam_learning_flkc_correction_now_limit_low | f32 | -3.8 | same | [828C] > **it** | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EF8` | knock_back_to_iam_learning_limit_1 | f32 | 0.35 | same | **it** > [3234] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EFC` | knock_back_to_iam_learning_limit_2 | f32 | 0.31 | same | **it** > [3234] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F00` | knock_back_to_iam_learning_limit_3 | f32 | 0.69 | same | [3234] > **it** | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F04` | knock_back_to_iam_learning_knock_advance_max_blended_factor | f32 | 0.4 | same | ([8258] * **it**) > [828C] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F08` | knock_back_to_iam_learning_flkc_correction_now_factor | f32 | -0.4 | same | [828C] > ([8258] * **it**) | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F24` | flkc_cell_pick_rpm_margin | f32 | 50 | same | (? - **it**) > [6624] | `0x0461D2` flkc_cell_pick |
| `0x0D2F38` | flkc_cell_pick_load_margin | f32 | 0.02 | same | (? - **it**) > [63F8] | `0x0461D2` flkc_cell_pick |
| `0x0D2F3C` | value_828C_smoothing | f32 | 0.02 | same | [828C] = smooth(min(?, 0), [828C], **it**) or min(?, 0) or ?<br>returns smooth(min(?, 0), [828C], **it**) or min(?, 0) or ? | `0x046296` flkc_correction_filtered |
| `0x0D2F40` | flkc_advance_branch_limit | f32 | 100 | same | **it** > [8258] | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F54` | flkc_last_step_up_a | f32 | 0.35 | same | [8290] = **it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F58` | flkc_last_step_up_b | f32 | 0.35 | same | [8290] = **it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F5C` | flkc_last_step_down_a | f32 | 1.4 | same | [8290] = -**it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F60` | flkc_last_step_down_b | f32 | 1.4 | same | [8290] = -**it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F64` | flkc_step_strong_knock | f32 | 2.8 | same | a cell = limit((? - **it**), -15 to 8) | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F68` | flkc_last_step_strong | f32 | 2.8 | same | [8290] = -**it** | `0x0463BA` flkc_step_up_or_down |

## Cells in the list

| Cell | Project name |
|---|---|
| `[320C]` | idle_balance_timing_kept |
| `[322C]` | learned_advance_kept |
| `[3234]` | iam |
| `[323C]` | iam_step_size |
| `[43FC]` | rear_o2_volts_raw |
| `[5E74]` | passes_since_gearbox_request |
| `[5E94]` | gearbox_torque_request |
| `[620C]` | manifold_pressure |
| `[6210]` | manifold_pressure_minus_outside |
| `[62DC]` | throttle_plate_angle |
| `[62F4]` | plate_airflow_step |
| `[62F8]` | plate_opening_above_idle_plate |
| `[6350]` | coolant_temp |
| `[6364]` | intake_air_temp |
| `[63F8]` | engine_load |
| `[64E0]` | pedal_percent_change_2_passes |
| `[653C]` | front_o2_lambda_atm_comp |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6634]` | rpm_change |
| `[67EC]` | passes_since_cranking |
| `[6898]` | atm_pressure_current |
| `[73E8]` | transient_airpressure_factor |
| `[79A8]` | exhaust_temp_estimate_slow |
| `[7F20]` | coast_timing_unused_part |
| `[7F48]` | base_timing_filtered |
| `[7F58]` | base_timing_new |
| `[7F5C]` | base_timing_last |
| `[7F60]` | calls_since_8075_bit1_rose |
| `[7F84]` | rpm_minus_idle_target_timing |
| `[7F88]` | idle_speed_timing_low_band |
| `[7F90]` | idle_rpm_error_abs |
| `[7FB0]` | cold_retard_cruise_factor_lag |
| `[7FB4]` | cold_retard_cruise_factor |
| `[7FB8]` | cold_retard_start_coolant_factor |
| `[7FBC]` | cold_start_retard |
| `[7FC0]` | integ_7FBC_hi |
| `[7FC4]` | timing_int_bound_1 |
| `[7FC8]` | timing_int_bound_2 |
| `[7FCC]` | timing_int_bound_2_last |
| `[7FD0]` | timing_int_bound_3 |
| `[7FD4]` | cold_retard_pressure_sensor_ok_factor |
| `[7FE4]` | timing_int_lag_passes |
| `[7FE6]` | cold_retard_idle_state_passes |
| `[7FE8]` | passes_since_neutral_came_in |
| `[7FEA]` | cold_retard_window_b_passes |
| `[7FF8]` | timing_int_since_cruise |
| `[7FFC]` | timing_int_since_sai |
| `[8004]` | ol_timing_retard_ramp |
| `[8008]` | ol_timing_retard_gain |
| `[800C]` | enrichment_for_timing_held |
| `[8010]` | enrichment_for_timing |
| `[8018]` | timing_801x_map |
| `[801F]` | ramp_counter |
| `[8020]` | cut_exit_retard_state |
| `[8024]` | cut_exit_retard_upper_limit |
| `[802E]` | knock_adv_wait_a |
| `[8030]` | knock_adv_wait_b |
| `[8032]` | cut_exit_count_a |
| `[8033]` | cut_exit_count_b |
| `[8048]` | gearbox_retard_passes |
| `[804C]` | engine_speed_lagged |
| `[8050]` | rpm_for_pull_lag |
| `[8054]` | pull_lag_band |
| `[8058]` | pull_lag_step |
| `[805C]` | tip_in_timing_pull |
| `[8068]` | tip_in_pull_factor_one |
| `[8076]` | tipin_pull_passes |
| `[8078]` | idle_bit_1_passes |
| `[807A]` | tipin_window_passes_a |
| `[807C]` | tipin_window_passes_b |
| `[807E]` | tip_in_allowed_passes |
| `[8084]` | timing_pull_high_input |
| `[8088]` | idle_balance_timing_0 |
| `[8099]` | idle_balance_timing_gate_value_2 |
| `[80AC]` | boot2_commands_open |
| `[80B4]` | timing_term_settles_at_zero |
| `[80B8]` | timing_learned_advance_term |
| `[80BC]` | learned_advance_air_part |
| `[80C0]` | low_target_calls |
| `[80C4]` | timing_term_one_call_zero |
| `[80C8]` | calls_since_80C9_rise |
| `[80D8]` | one_call_timing_passes_since |
| `[80DC]` | timing_addend_speed_deviation |
| `[80E0]` | speed_change_timing_by_rpm_trend |
| `[80E8]` | low_pulse_timing_zero |
| `[80F0]` | timing_per_gear_term |
| `[80F4]` | timing_term_80F0_goal |
| `[80FC]` | knock_offset_gain |
| `[8100]` | knock_spread_gain |
| `[8104]` | knock_level_lag_k |
| `[8108]` | knock_rpm_delta_1 |
| `[810C]` | knock_rpm_delta_5 |
| `[8124]` | knock_window_a |
| `[8128]` | knock_window_b |
| `[812C]` | knock_k |
| `[8130]` | knock_k_second |
| `[8144]` | knock_offset_step |
| `[8148]` | knock_baseline_now |
| `[8150]` | knock_spread_now |
| `[8154]` | knock_threshold |
| `[8158]` | knock_threshold_second |
| `[81AC]` | knock_slot |
| `[81B1]` | knock_gain_step_new |
| `[81C0]` | knock_spread_gain_steady |
| `[81C4]` | knock_spread_gain_rpm_change |
| `[81C8]` | knock_table_0AE00C_now |
| `[81CC]` | knock_table_0AE020_now |
| `[81F0]` | fbkc |
| `[81F4]` | load_lag |
| `[81F8]` | load_minus_lag |
| `[8204]` | knock_probe_table_zero |
| `[8208]` | knock_probe_ramp_zero |
| `[820C]` | knock_probe_pedal_rpm |
| `[8210]` | lowest_iat |
| `[8214]` | knock_probe_weight |
| `[8218]` | knock_probe_iat_ramp_val |
| `[8220]` | knock_probe_ramp_step |
| `[8226]` | knock_probe_pedal_count |
| `[822A]` | knock_probe_count_a |
| `[822B]` | knock_probe_count_b |
| `[822C]` | knock_passes_since_cl_ol_delay |
| `[822E]` | knock_probe_up_count |
| `[822F]` | knock_probe_down_count |
| `[8230]` | knock_probe_reset_count |
| `[8231]` | knock_probe_ramp_count |
| `[8232]` | knock_probe_ramp_gate |
| `[8240]` | cnt_5BE2_set |
| `[8242]` | knock_probe_passes_8242 |
| `[8244]` | knock_probe_passes_8244 |
| `[8246]` | knock_probe_passes_8246 |
| `[8249]` | cnt_798C_pos |
| `[8258]` | knock_advance_max_blended |
| `[825C]` | knock_advance_max_degrees |
| `[8260]` | knock_advance_applied |
| `[8268]` | knock_advance_extra |
| `[826C]` | kc_gain_0AE664 |
| `[8276]` | iam_steps_at_end |
| `[828C]` | flkc_correction_now |
| `[8290]` | flkc_scaled_step_unused |
| `[8296]` | flkc_steps_in_large_step_mode |
| `[8299]` | flkc_cells_raised |
| `[8584]` | request_as_sport_pedal_percent |
| `[895C]` | idle_speed_target_final |
