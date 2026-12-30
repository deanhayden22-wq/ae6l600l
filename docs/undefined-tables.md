# Tables no definition names: what the code does with them

Reference for open-holes item 7. Made by running each real reader in the emulator on random states
(`scripts/trace/table_probe.py`): the "read at" cell is the RAM value that arrives at the lookup, "moves first" are the cells that change
when only the lookup result is changed. ROM 20.19c. Corrections items 369 and 370.

How to use it:

* The **addresses are descriptor records**, not data. `scripts/desc_types.py` `read_table()` gives axes and values.
* "Moves first" is the next cell, not the end effect. Follow that cell before editing anything.
* Cell names are project labels, a lead and not proof. The addresses are measured.
* Flat tables (every cell equal) are left out.
* Nothing here is a recommendation to edit. No table in this list has been tried on the car.

## Fuel, closed loop, ignition, knock (`0x02E000`..`0x046FFF`)

<!-- fuel and ignition -->
| Record | Size | Values | Read at (cell) | Reader | Moves first |
|---|---|---|---|---|---|
| `0x0AB51C` | x2 | 48.46 to 65.43 | `[6624]` rpm_current | `0x037710` per_cyl_addend_7A78 | `[7AA4]`, `[7A9E]` |
| `0x0AB880` | x10 | 9 to 8000 | `[6624]` rpm_current | `0x037710` per_cyl_addend_7A78 | `[7AA4]`, `[7A9D]` |
| `0x0AC298` | x24 | 0 to 6 | worked out in the code | `0x03C516` torque_cut_pattern_flags | `[7D1F]`, `[7D0A]` |
| `0x0AC2B0` | x16 | 0 to 15 | `[6354]` ect_gated_c | `0x02F494` cranking_injection_counts | `[72A0]` gbr_fuel_72A0, `[72D6]` |
| `0x0AC2D0` | x16 | 6 to 12 | `[8000]` ramp_out_8000 | `0x02F494` cranking_injection_counts | `[72D6]` |
| `0x0AC388` | x16 | 38 to 116 | `[6350]` ect_current | `0x02FB96` long_crank_fuel_reduction_72F4 | `[72F9]` |
| `0x0AC394` | x16 | 38 to 116 | `[6350]` ect_current | `0x02FB96` long_crank_fuel_reduction_72F4 | `[72F9]` |
| `0x0AC3A0` | x16 | 1 to 8 | `[6350]` ect_current | `0x0304BE` post_start_addend_7354 | `[7354]` post_start_addend_a, `[7358]` post_start_a_state |
| `0x0AC3AC` | x16 | 1 to 8 | `[6350]` ect_current | `0x0304BE` post_start_addend_7354 | `[7358]` post_start_a_state, `[736A]` |
| `0x0AC3F4` | x10 | 0.9766 to 1.953 | `[7414]` | `0x030F02`  | `[73F0]`, `[741C]` |
| `0x0AC430` | x16 | 8 to 15 | `[6354]` ect_gated_c | `0x03110C` transient_multiplier_seed_decay | `[7440]`, `[7441]` ffb_mult_decay_counter |
| `0x0AC450` | x4 | 0 to 100 | `[6624]` rpm_current | `0x031A6A` post_cut_hold_7464 | `[7467]` |
| `0x0AC4C0` | x9 | 1.102 to 1.25 | `[7720]` afc_40C8_copy | `0x032B5E` afc_hi_bound_select | `[7710]` afc_hi_bound |
| `0x0AC4D4` | x9 | 0.75 to 0.9531 | `[7720]` afc_40C8_copy | `0x032E28` afc_lo_bound_update | `[77AC]` |
| `0x0AC4E8` | x16 | 0 to 1 | `[62F8]` plate_opening_above_idle_plate | `0x033FCE` cl_target_warmup_limit_7800 | `[77FC]`, `[7800]` cl_target_warmup_limit |
| `0x0AC558` | x12 | 0.3984 to 1 | `[78B0]` afc_axis_val_A | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC56C` | x9 | 0.6016 to 1 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC580` | x12 | 0.3984 to 1 | `[78B0]` afc_axis_val_A | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC594` | x9 | 0.6016 to 1 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC5F8` (changed) | x6 | 1 to 1.047 | `[7E90]` timing_final_slot0 and `[7F48]` fn_3684A_term_7F48 | `0x036848`  | `[79A4]` thermal_model_stage1, `[79A8]` thermal_model_stage2 |
| `0x0AC60C` | x6 | 1 to 1.047 | `[7E90]` timing_final_slot0 and `[7F48]` fn_3684A_term_7F48 | `0x036848`  | `[79A4]` thermal_model_stage1, `[79A8]` thermal_model_stage2 |
| `0x0AC620` | x16 | 0 to 0.3008 | `[6350]` ect_current | `0x036B48`  | `[7A08]` fuel_correction_B |
| `0x0AC710` | x7 | -0.03516 to 0 | `[6624]` rpm_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B7C]` blk7B7C_state_A, `[7B8C]` blk7B7C_sum_S |
| `0x0AC724` | x7 | 0.01172 to 0.02344 | `[6624]` rpm_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B80]` blk7B7C_state_C, `[7B8C]` blk7B7C_sum_S |
| `0x0AC74C` | x7 | -0.03125 to 0 | `[6624]` rpm_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B88]` blk7B7C_state_D, `[7B8C]` blk7B7C_sum_S |
| `0x0AC760` | x8 | 1 to 1.266 | `[7344]` fuel_per_cyl_struct | `0x0397AC` small_pulse_factor_F | `[7BC8]`, `[7BC4]` fuel_correction_C |
| `0x0AC788` | x7 | 0 to 1 | `[6574]` | `0x039F42`  | `[7BF8]`, `[7BE8]` |
| `0x0AC79C` | x7 | 0 to 1 | `[68D0]` sai_expected_rise_on_68D0 | `0x039F42`  | `[7BFC]`, `[7BE8]` |
| `0x0AC818` | x16 | 0.9 to 0.96 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC82C` | x16 | 0.9 to 0.96 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC840` | x16 | 0.85 to 0.94 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC854` | x16 | 0.85 to 0.94 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC868` | x16 | 0.9 to 0.96 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC87C` | x16 | 0.9 to 0.96 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC890` | x16 | 0.875 to 0.9 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC8A4` | x16 | 0.875 to 0.9 | `[6354]` ect_gated_c | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` coolant_decay_accumulator |
| `0x0AC8B8` | x16 | 63 to 1875 | `[6350]` ect_current | `0x02F768` start_history_clear | a limit or count: compared, not added |
| `0x0ACB54` (changed) | x16 | 0.2998 to 3.4 | `[6350]` ect_current | `0x030C38` transient_residual_writer | `[73B8]`, `[73B4]` |
| `0x0ACB68` (changed) | x16 | 0.25 to 3.4 | `[6350]` ect_current | `0x030C38` transient_residual_writer | `[73B8]`, `[73B4]` |
| `0x0ACBB8` | x16 | 1 to 1.15 | `[6624]` rpm_current | `0x030C38` transient_residual_writer | `[73C4]`, `[73B4]` |
| `0x0ACC08` | x16 | 0.5 to 1 | `[6624]` rpm_current | `0x030C38` transient_residual_writer | `[73C8]`, `[73B4]` |
| `0x0ACC94` | x13 | -0.2998 to 2 | `[73EC]` | `0x030F02`  | `[73F0]`, `[7418]` |
| `0x0ACCA8` | x13 | -0.2998 to 2 | `[73EC]` | `0x030F02`  | `[73F0]`, `[7418]` |
| `0x0ACCBC` | x11 | 0.2998 to 1 | `[73B0]` gbr_fuel_73B0 | `0x030F02`  | `[7420]`, `[73F0]` |
| `0x0ACCD0` | x11 | 0.2998 to 3 | `[73B0]` gbr_fuel_73B0 | `0x030F02`  | `[7424]`, `[73F0]` |
| `0x0ACD34` | x8 | 0.06 to 0.09998 | `[7414]` | `0x0312DE` transient_rate_and_follower | `[73EC]` |
| `0x0ACD7C` | x16 | 1.25 to 2.2 | `[6354]` ect_gated_c | `0x030B68` base_fuel_table_calc | `[73E0]` gbr_fuel_73E0, `[7400]` base_fuel_table_output |
| `0x0ACD7C` | x16 | 1.25 to 2.2 | `[6354]` ect_gated_c | `0x03110C` transient_multiplier_seed_decay | `[73E0]` gbr_fuel_73E0, `[7400]` base_fuel_table_output |
| `0x0ACD90` | x16 | 0 to 2.75 | `[6354]` ect_gated_c | `0x030B68` base_fuel_table_calc | `[7400]` base_fuel_table_output, `[73E4]` |
| `0x0ACD90` | x16 | 0 to 2.75 | `[6354]` ect_gated_c | `0x03110C` transient_multiplier_seed_decay | `[7400]` base_fuel_table_output, `[73E4]` |
| `0x0ACDA4` | x16 | 1.25 to 2.2 | `[6354]` ect_gated_c | `0x03110C` transient_multiplier_seed_decay | `[73E0]` gbr_fuel_73E0, `[7400]` base_fuel_table_output |
| `0x0ACDB8` | x16 | 0 to 2.75 | `[6354]` ect_gated_c | `0x03110C` transient_multiplier_seed_decay | `[7400]` base_fuel_table_output, `[73E4]` |
| `0x0ACDF4` | x16 | 393 to 1.272e+04 | worked out in the code | `0x03160E` lookup_0ACDF4 | returned to the caller |
| `0x0ACE00` | x16 | 393 to 1.272e+04 | `[6354]` ect_gated_c | `0x03161E` closed_loop_permission_writer | `[7456]` cl_speed_threshold_2 |
| `0x0ACE20` | x13 | 0 to 0.711 | worked out in the code | `0x03286C` exp_neg_approx | returned: e to the minus x |
| `0x0ACE60` | x6 | 32 to 2188 | worked out in the code | `0x033AD4` post_lean_counter_7824 | returned to the caller |
| `0x0ACEF0` | x6 | 123 to 234 | `[7874]` copy_of_7D68 | `0x034CEE`  | `[787C]` |
| `0x0ACF3C` | x12 | -0.02499 to -0.02 | `[78B0]` afc_axis_val_A | `0x0353BC` ctl7904_gain_and_window_select | `[78CC]` |
| `0x0ACF50` | x12 | 0.00999 to 0.02499 | `[78B0]` afc_axis_val_A | `0x0353BC` ctl7904_gain_and_window_select | `[78D0]` |
| `0x0ACF64` | x9 | 0.00301 to 0.03 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78D4]`, `[78DC]` |
| `0x0ACF78` | x9 | 0.007 to 0.03 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78E0]` |
| `0x0ACF8C` | x12 | -0.02499 to -0.02 | `[78B0]` afc_axis_val_A | `0x0353BC` ctl7904_gain_and_window_select | `[78CC]` |
| `0x0ACFA0` | x12 | 0.00999 to 0.02499 | `[78B0]` afc_axis_val_A | `0x0353BC` ctl7904_gain_and_window_select | `[78D0]` |
| `0x0ACFC8` | x5 | 0.01199 to 0.015 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78E0]` |
| `0x0ACFDC` | x9 | 0.0007 to 0.00301 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78D4]`, `[78DC]` |
| `0x0ACFF0` | x9 | 0.0007 to 0.00301 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78E0]` |
| `0x0AD054` | x16 | 0 to 2.9e+04 | `[6354]` ect_gated_c | `0x034EC8` ctl7904_init | `[78B0]` afc_axis_val_A |
| `0x0AD0F0` | x16 | 11.6 to 81 | `[7A34]` | `0x03700A` hot_enrichment_gates | `[7A3C]` |
| `0x0AD168` | x7 | 0 to 1 | `[63F8]` engine_load_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD17C` | x7 | 0.3 to 1 | `[63F8]` engine_load_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD1A4` | x7 | 0.5 to 1 | `[63F8]` engine_load_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B94]` blk7B7C_out_O2 |
| `0x0AD1B8` | x7 | 0 to 1 | `[6350]` ect_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD1CC` | x7 | 1 to 2 | `[6350]` ect_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD1F4` | x7 | 1 to 1.5 | `[6350]` ect_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B94]` blk7B7C_out_O2 |
| `0x0AD230` | x7 | 0.00024 to 0.00073 | `[6624]` rpm_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B80]` blk7B7C_state_C |
| `0x0AD244` | x7 | 0.00012 to 0.00024 | `[6624]` rpm_current | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B88]` blk7B7C_state_D |
| `0x0AD26C` | x16 | 11.6 to 19.8 | `[6364]` iat_current | `0x0399FE` write_7BE0_enable | returned to the caller |
| `0x0AD348` | x16 | 0.85 to 0.9499 | `[6364]` iat_current | `0x039D1C`  | `[7BD8]`, `[7BDC]` default_fuel_multiplier |
| `0x0AD400` | x8 | 38 to 63 | `[6624]` rpm_current | `0x03AE6C` overrun_tier_comparator | a limit or count: compared, not added |
| `0x0AD420` | x16 | 1300 to 2300 | `[6350]` ect_current | `0x03C82E` gearbox_cut_amount | `[7D34]`, `[7D24]` |
| `0x0AD434` | x9 | 0 to 255 | worked out in the code | `0x03C972` gearbox_cut_pattern | `[7D42]`, `[7D28]` gbr_tim_7D28 |
| `0x0AD440` | x9 | 0 to 255 | worked out in the code | `0x03C516` torque_cut_pattern_flags | `[7D08]` gbr_tim_7D08, `[7D0A]` |
| `0x0AD464` | x7 | 0.8 to 5.4 | `[6624]` rpm_current | `0x037710` per_cyl_addend_7A78 | `[7AA8]`, `[7A9C]` |
| `0x0AD524` | 7x5 | 0.5469 to 1 | `[6624]` rpm_current x `[6350]` ect_current | `0x02FAD4` cranking_rpm_factor_72F0 | `[72F0]` |
| `0x0AD540` | 7x5 | 0.5469 to 1 | `[6624]` rpm_current x `[6350]` ect_current | `0x02FAD4` cranking_rpm_factor_72F0 | `[72F0]` |
| `0x0AD594` | 4x5 | 1 to 1.812 | `[6898]` atm_pressure_current x `[6354]` ect_gated_c | `0x0304BE` post_start_addend_7354 | `[7354]` post_start_addend_a |
| `0x0AD5CC` | 4x5 | 1 to 1.812 | `[6898]` atm_pressure_current x `[6354]` ect_gated_c | `0x03082E` post_start_addend_7374 | `[7374]` post_start_addend_b |
| `0x0AD63C` | 10x16 | 0 to 0.03125 | worked out in the code x `[6354]` ect_gated_c | `0x033FCE` cl_target_warmup_limit_7800 | `[77FC]`, `[7800]` cl_target_warmup_limit |
| `0x0AD658` | 10x16 | 0 to 1 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x033FCE` cl_target_warmup_limit_7800 | `[77FC]`, `[7800]` cl_target_warmup_limit |
| `0x0AD7A8` | 12x10 | 0 to 0.2969 | `[8E38]` sai_coolant_at_start x worked out in the code | `0x039F42`  | `[7BF0]`, `[7BE4]` transient_fuel_comp |
| `0x0AD7C4` | 16x15 | 0 to 8 | `[5D5C]` x `[5E64]` | `0x03C82E` gearbox_cut_amount | `[7D38]`, `[7D24]` |
| `0x0AD7F4` | 3x16 | 1 to 12.11 | `[6350]` ect_current x `[620C]` manifold_pressure_map | `0x030C38` transient_residual_writer | `[73BC]`, `[73B4]` |
| `0x0AD810` | 3x16 | 1 to 12.11 | `[6350]` ect_current x `[620C]` manifold_pressure_map | `0x030C38` transient_residual_writer | `[73BC]`, `[73B4]` |
| `0x0AD82C` | 3x16 | 1 to 12.11 | `[6350]` ect_current x `[620C]` manifold_pressure_map | `0x030C38` transient_residual_writer | `[73BC]`, `[73B4]` |
| `0x0AD864` | 9x8 | 2 to 8.75 | `[63C4]` mass_airflow_gps x `[6624]` rpm_current | `0x031DB4` afc_model_operating_point | `[76F0]` exhaust_computed |
| `0x0AD8D4` | 10x11 | -0.15 to -0.008 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x033CC0` cl_target_load_table | returned to the caller |
| `0x0AD90C` | 12x13 | -0.15 to -0.00475 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x033CC0` cl_target_load_table | returned to the caller |
| `0x0AD944` | 2x16 | 400 to 4250 | `[6354]` ect_gated_c x `[6368]` | `0x034F94` enable_gate_7912 | `[793C]` |
| `0x0AD960` | 15x12 | 390.5 to 866.2 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x036848`  | `[79A4]` thermal_model_stage1, `[79A8]` thermal_model_stage2 |
| `0x0AD97C` | 15x12 | 390.5 to 1138 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x036848`  | `[79A4]` thermal_model_stage1, `[79A8]` thermal_model_stage2 |
| `0x0AD998` | 13x12 | 0.01953 to 0.07422 | worked out in the code x worked out in the code | `0x036008` ol_gate_init | `[79A4]`, `[79A8]` thermal model |
| `0x0AD998` | 13x12 | 0.01953 to 0.07422 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x036848`  | `[79A4]`, `[79A8]` thermal model |
| `0x0AD9B4` | 13x12 | 0.01172 to 0.1094 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x036848`  | `[79A4]` thermal_model_stage1, `[79A8]` thermal_model_stage2 |
| `0x0AD9EC` | 7x10 | 0.9 to 1.6 | `[65FC]` vehicle_speed_kmh x `[6624]` rpm_current | `0x036F76` hot_enrichment_load_gate_7A28 | `[7A24]` ol_transition_check_GBR, `[7A28]` |
| `0x0ADAAC` | x16 | -20 to 20.08 | `[6350]` ect_current | `0x03ED56` cap_load_value_7ECC | `[7ECC]` timing_cap_A_load |
| `0x0ADAC0` | x5 | -2.07 to 8.125 | `[6624]` rpm_current | `0x03ED56` cap_load_value_7ECC | `[7ED0]`, `[7ECC]` timing_cap_A_load |
| `0x0ADAD4` | x5 | 0.03906 to 8.125 | `[6624]` rpm_current | `0x03ED56` cap_load_value_7ECC | `[7ED0]`, `[7ECC]` timing_cap_A_load |
| `0x0ADAE8` | x5 | 4.961 to 28.16 | `[6624]` rpm_current | `0x03ED56` cap_load_value_7ECC | `[7ED0]`, `[7ECC]` timing_cap_A_load |
| `0x0ADAFC` | x8 | 0.03906 to 68.95 | worked out in the code | `0x03F00C` logged_timing_bounds | never: only from 12000 rpm (item 118) |
| `0x0ADB10` | x16 | 7.383 to 20.04 | `[620C]` manifold_pressure_map | `0x03F00C` logged_timing_bounds | `[7EC8]` clutch_lift_retard_deg |
| `0x0ADBB0` | x16 | 0.03906 to 8.125 | `[6350]` ect_current | `0x03FCA2` closed_throttle_base_timing_7F18 | `[7F18]`, `[7F38]` |
| `0x0ADD90` | x16 | 75 to 100 | `[6354]` ect_gated_c | `0x040AF6` timing_integrator_bound_factors | `[7FB8]` bound_taper_7FB8 |
| `0x0ADDA4` | x16 | 75 to 100 | `[6354]` ect_gated_c | `0x040AF6` timing_integrator_bound_factors | `[7FB8]` bound_taper_7FB8 |
| `0x0ADDE0` | x7 | 0 to 1 | `[6624]` rpm_current | `0x0415B8` ramp_state_machine_8000 | step of the timing ramp `[8000]` in state 2 |
| `0x0ADE08` | x16 | -24.96 to 0 | `[6350]` ect_current | `0x041BE4` cut_exit_retard_8028 | `[8020]` cut_exit_retard_state, `[8028]` cut_exit_retard_term |
| `0x0ADE1C` | x7 | -20.04 to 0 | `[5E64]` | `0x041E00` write_803C_requested_retard | `[8044]`, `[803C]` |
| `0x0ADE30` | x13 | 1.055 to 49.92 | `[6624]` rpm_current | `0x041E00` write_803C_requested_retard | `[803C]` |
| `0x0ADE58` | x8 | -24.96 to -15.12 | `[8070]` | `0x042506`  | `[8060]` |
| `0x0ADE80` | x8 | -24.96 to -15.12 | `[8070]` | `0x042506`  | `[8060]` |
| `0x0ADEA8` | x8 | -24.96 to -15.12 | `[62F4]` plate_airflow_step | `0x042506`  | `[8060]` |
| `0x0ADED0` | x8 | -24.96 to -15.12 | `[8070]` | `0x042506`  | `[8060]` |
| `0x0ADEF8` | x8 | -24.96 to -15.12 | `[62F4]` plate_airflow_step | `0x042506`  | `[8060]` |
| `0x0ADF34` | x16 | 0.2969 to 1 | `[6350]` ect_current | `0x0429D2`  | `[806C]` |
| `0x0ADF48` | x16 | 0.2969 to 1 | `[6350]` ect_current | `0x0429D2`  | `[806C]` |
| `0x0AE0D8` | x16 | 0 to 7e+04 | `[6354]` ect_gated_c | `0x0415B8` ramp_state_machine_8000 | `[8014]` |
| `0x0AE0EC` | x16 | 0 to 176 | `[6354]` ect_gated_c | `0x0415B8` ramp_state_machine_8000 | `[801C]` |
| `0x0AE10C` | x7 | 0.05 to 0.08299 | `[6624]` rpm_current | `0x043D68` knock_gain_set | `[81C4]`, `[8100]` knock_spread_gain |
| `0x0AE140` | x16 | 300 to 500 | worked out in the code | `0x03E8DC` spark_mode_7E88 | `[7E80]`, `[7E78]` |
| `0x0AE14C` | x16 | 100 to 200 | worked out in the code | `0x03E8DC` spark_mode_7E88 | `[7E84]`, `[7E78]` |
| `0x0AE260` | x7 | -2.844 to 2.844 | `[6650]` | `0x043368` write_80DC_speed_change_term | `[80E0]` trend_term_0AE260_of_6650, `[80DC]` timing_addend_speed_deviation |
| `0x0AE278` | x18 | 35 to 50 | `[6624]` rpm_current | `0x043D68` knock_gain_set | `[4314]` knock_window_len_deg, `[8128]` knock_window_b |
| `0x0AE284` | x65 | 0 to 304 | `[4304]` knock_sample_v | `0x043782` knock_detector | `[8138]` knock_signal_proc, `[813C]` knock_common_level |
| `0x0AE290` | x10 | 8 to 13 | `[6624]` rpm_current | `0x043782` knock_detector | `[8150]` knock_deviation, `[818C]` knock_headroom_level |
| `0x0AE2D8` | x8 | 0.25 to 3.75 | `[3234]` ram_IAM | `0x04687A` flkc_raised_cell_count | `[82A4]`, `[829A]` |
| `0x0AE300` | 3x6 | 4.961 to 11.99 | `[63F8]` engine_load_current x `[6624]` rpm_current | `0x03FCA2` closed_throttle_base_timing_7F18 | `[7F18]`, `[7F1C]` |
| `0x0AE3A8` | 3x9 | -4.531 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE3C4` | 3x9 | -4.531 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE3E0` | 9x9 | -5.938 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE3FC` | 9x9 | -5.938 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE418` | 2x9 | -8.594 to 6.562 | `[6624]` rpm_current and `[6630]` rpm_lag_6630 x `[895C]` idle_speed_target_final | `0x040528` idle_ign_offset_7F74_calc | `[7F9C]`, `[7F74]` idle_ign_offset_7F74 |
| `0x0AE434` | 2x9 | -5.938 to 5 | `[6624]` rpm_current and `[6630]` rpm_lag_6630 x `[895C]` idle_speed_target_final | `0x040528` idle_ign_offset_7F74_calc | `[7F9C]`, `[7F74]` idle_ign_offset_7F74 |
| `0x0AE450` | 2x16 | 0 to 4.922 | `[6350]` ect_current x `[63F8]` engine_load_current | `0x0415B8` ramp_state_machine_8000 | `[8018]`, `[8004]` ramp_state_8004 |
| `0x0AE46C` | 6x16 | 0 to 20.04 | `[6350]` ect_current x `[63F8]` engine_load_current | `0x0415B8` ramp_state_machine_8000 | `[8018]`, `[8004]` ramp_state_8004 |
| `0x0AE488` | 2x8 | 0 to 1 | `[62DC]` throttle_plate_angle x worked out in the code | `0x0415B8` ramp_state_machine_8000 | step of the timing ramp `[8000]` in state 2 |
<!-- end fuel and ignition -->
