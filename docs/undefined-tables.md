# Tables no definition names: what the code does with them

Reference for open-holes item 7. Made by running each real reader in the emulator on random states
(`scripts/trace/table_probe.py`): the "read at" cell is the RAM value that arrives at the lookup, "moves first" are the cells that change
when only the lookup result is changed. ROM 20.19c. Corrections items 369 and 370.

How to use it:

* The **addresses are descriptor records**, not data. `scripts/desc_types.py` `read_table()` gives axes and values.
* "Moves first" is the next cell, not the end effect. Follow that cell before editing anything:
  `0x0AA89C` moves a wastegate cell that only an unused branch reads.
* Cell names are project labels, a lead and not proof. The addresses are measured.
* Flat tables (every cell equal) are left out.
* Nothing here is a recommendation to edit. No table in this list has been tried on the car.

## Fuel, closed loop, ignition, knock (`0x02E000`..`0x046FFF`)

<!-- fuel and ignition -->
| Record | Size | Values | Read at (cell) | Reader | Moves first |
|---|---|---|---|---|---|
| `0x0AB51C` | x2 | 48.46 to 65.43 | `[6624]` rpm | `0x037710` per_cyl_addend_7A78 | `[7AA4]`, `[7A9E]` |
| `0x0AB880` | x10 | 9 to 8000 | `[6624]` rpm | `0x037710` per_cyl_addend_7A78 | `[7AA4]`, `[7A9D]` |
| `0x0AC298` | x24 | 0 to 6 | worked out in the code | `0x03C516` torque_cut_pattern_flags | `[7D1F]`, `[7D0A]` |
| `0x0AC2B0` | x16 | 0 to 15 | `[6354]` coolant_temp_70_on_fault | `0x02F494` cranking_injection_counts | `[72A0]` cranking_injection_count_72A0, `[72D6]` |
| `0x0AC2D0` | x16 | 6 to 12 | `[8000]` ramp_out_8000 | `0x02F494` cranking_injection_counts | `[72D6]` |
| `0x0AC388` | x16 | 38 to 116 | `[6350]` coolant_temp | `0x02FB96` long_crank_fuel_reduction_72F4 | `[72F9]` |
| `0x0AC394` | x16 | 38 to 116 | `[6350]` coolant_temp | `0x02FB96` long_crank_fuel_reduction_72F4 | `[72F9]` |
| `0x0AC3A0` | x16 | 1 to 8 | `[6350]` coolant_temp | `0x0304BE` post_start_addend_7354 | `[7354]` post_start_addend_a, `[7358]` post_start_a_state |
| `0x0AC3AC` | x16 | 1 to 8 | `[6350]` coolant_temp | `0x0304BE` post_start_addend_7354 | `[7358]` post_start_a_state, `[736A]` |
| `0x0AC3F4` | x10 | 0.9766 to 1.953 | `[7414]` | `0x030F02`  | `[73F0]`, `[741C]` |
| `0x0AC430` | x16 | 8 to 15 | `[6354]` coolant_temp_70_on_fault | `0x03110C` transient_multiplier_seed_decay | `[7440]`, `[7441]` ffb_mult_decay_counter |
| `0x0AC450` | x4 | 0 to 100 | `[6624]` rpm | `0x031A6A` post_cut_hold_7464 | `[7467]` |
| `0x0AC4C0` | x9 | 1.102 to 1.25 | `[7720]` afc_40C8_copy | `0x032B5E` afc_hi_bound_select | `[7710]` afc_hi_bound |
| `0x0AC4D4` | x9 | 0.75 to 0.9531 | `[7720]` afc_40C8_copy | `0x032E28` afc_lo_bound_update | `[77AC]` |
| `0x0AC4E8` | x16 | 0 to 1 | `[62F8]` plate_opening_above_idle_plate | `0x033FCE` cl_target_warmup_limit_7800 | `[77FC]`, `[7800]` cl_target_warmup_limit |
| `0x0AC558` | x12 | 0.3984 to 1 | `[78B0]` air_mass_sum_since_start | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC56C` | x9 | 0.6016 to 1 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC580` | x12 | 0.3984 to 1 | `[78B0]` air_mass_sum_since_start | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC594` | x9 | 0.6016 to 1 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78C4]` |
| `0x0AC5F8` (changed) | x6 | 1 to 1.047 | `[7E90]` timing_final_slot0 and `[7F48]` base_timing_filtered | `0x036848`  | `[79A4]` exhaust_temp_estimate, `[79A8]` exhaust_temp_estimate_slow |
| `0x0AC60C` | x6 | 1 to 1.047 | `[7E90]` timing_final_slot0 and `[7F48]` base_timing_filtered | `0x036848`  | `[79A4]` exhaust_temp_estimate, `[79A8]` exhaust_temp_estimate_slow |
| `0x0AC620` | x16 | 0 to 0.3008 | `[6350]` coolant_temp | `0x036B48`  | `[7A08]` drive_off_enrich |
| `0x0AC710` | x7 | -0.03516 to 0 | `[6624]` rpm | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B7C]` blk7B7C_state_A, `[7B8C]` blk7B7C_sum_S |
| `0x0AC724` | x7 | 0.01172 to 0.02344 | `[6624]` rpm | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B80]` blk7B7C_state_C, `[7B8C]` blk7B7C_sum_S |
| `0x0AC74C` | x7 | -0.03125 to 0 | `[6624]` rpm | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B88]` blk7B7C_state_D, `[7B8C]` blk7B7C_sum_S |
| `0x0AC760` | x8 | 1 to 1.266 | `[7344]` base_pulse_small_check | `0x0397AC` small_pulse_factor_F | `[7BC8]`, `[7BC4]` small_pulse_factor |
| `0x0AC788` | x7 | 0 to 1 | `[6574]` | `0x039F42`  | `[7BF8]`, `[7BE8]` |
| `0x0AC79C` | x7 | 0 to 1 | `[68D0]` sai_expected_rise_on_68D0 | `0x039F42`  | `[7BFC]`, `[7BE8]` |
| `0x0AC818` | x16 | 0.9 to 0.96 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC82C` | x16 | 0.9 to 0.96 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC840` | x16 | 0.85 to 0.94 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC854` | x16 | 0.85 to 0.94 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC868` | x16 | 0.9 to 0.96 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC87C` | x16 | 0.9 to 0.96 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC890` | x16 | 0.875 to 0.9 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC8A4` | x16 | 0.875 to 0.9 | `[6354]` coolant_temp_70_on_fault | `0x02EFD2` per_channel_pulse_after_start_floor | `[7274]`, `[728C]` after_start_pulse_floor |
| `0x0AC8B8` | x16 | 63 to 1875 | `[6350]` coolant_temp | `0x02F768` start_history_clear | a limit or count: compared, not added |
| `0x0ACB54` (changed) | x16 | 0.2998 to 3.4 | `[6350]` coolant_temp | `0x030C38` transient_residual_writer | `[73B8]`, `[73B4]` |
| `0x0ACB68` (changed) | x16 | 0.25 to 3.4 | `[6350]` coolant_temp | `0x030C38` transient_residual_writer | `[73B8]`, `[73B4]` |
| `0x0ACBB8` | x16 | 1 to 1.15 | `[6624]` rpm | `0x030C38` transient_residual_writer | `[73C4]`, `[73B4]` |
| `0x0ACC08` | x16 | 0.5 to 1 | `[6624]` rpm | `0x030C38` transient_residual_writer | `[73C8]`, `[73B4]` |
| `0x0ACC94` | x13 | -0.2998 to 2 | `[73EC]` | `0x030F02`  | `[73F0]`, `[7418]` |
| `0x0ACCA8` | x13 | -0.2998 to 2 | `[73EC]` | `0x030F02`  | `[73F0]`, `[7418]` |
| `0x0ACCBC` | x11 | 0.2998 to 1 | `[73B0]` wall_model_load_input | `0x030F02`  | `[7420]`, `[73F0]` |
| `0x0ACCD0` | x11 | 0.2998 to 3 | `[73B0]` wall_model_load_input | `0x030F02`  | `[7424]`, `[73F0]` |
| `0x0ACD34` | x8 | 0.06 to 0.09998 | `[7414]` | `0x0312DE` transient_rate_and_follower | `[73EC]` |
| `0x0ACD7C` | x16 | 1.25 to 2.2 | `[6354]` coolant_temp_70_on_fault | `0x030B68` transient_multiplier_start | `[73E0]` transient_multiplier_part_1, `[7400]` transient_fuel_multiplier |
| `0x0ACD7C` | x16 | 1.25 to 2.2 | `[6354]` coolant_temp_70_on_fault | `0x03110C` transient_multiplier_seed_decay | `[73E0]` transient_multiplier_part_1, `[7400]` transient_fuel_multiplier |
| `0x0ACD90` | x16 | 0 to 2.75 | `[6354]` coolant_temp_70_on_fault | `0x030B68` transient_multiplier_start | `[7400]` transient_fuel_multiplier, `[73E4]` |
| `0x0ACD90` | x16 | 0 to 2.75 | `[6354]` coolant_temp_70_on_fault | `0x03110C` transient_multiplier_seed_decay | `[7400]` transient_fuel_multiplier, `[73E4]` |
| `0x0ACDA4` | x16 | 1.25 to 2.2 | `[6354]` coolant_temp_70_on_fault | `0x03110C` transient_multiplier_seed_decay | `[73E0]` transient_multiplier_part_1, `[7400]` transient_fuel_multiplier |
| `0x0ACDB8` | x16 | 0 to 2.75 | `[6354]` coolant_temp_70_on_fault | `0x03110C` transient_multiplier_seed_decay | `[7400]` transient_fuel_multiplier, `[73E4]` |
| `0x0ACDF4` | x16 | 393 to 1.272e+04 | worked out in the code | `0x03160E` lookup_0ACDF4 | returned to the caller |
| `0x0ACE00` | x16 | 393 to 1.272e+04 | `[6354]` coolant_temp_70_on_fault | `0x03161E` closed_loop_permission_writer | `[7456]` cl_start_delay_passes_b |
| `0x0ACE20` | x13 | 0 to 0.711 | worked out in the code | `0x03286C` exp_neg_approx | returned: e to the minus x |
| `0x0ACE60` | x6 | 32 to 2188 | worked out in the code | `0x033AD4` post_lean_counter_7824 | returned to the caller |
| `0x0ACEF0` | x6 | 123 to 234 | `[7874]` copy_of_7D68 | `0x034CEE`  | `[787C]` |
| `0x0ACF3C` | x12 | -0.02499 to -0.02 | `[78B0]` air_mass_sum_since_start | `0x0353BC` ctl7904_gain_and_window_select | `[78CC]` |
| `0x0ACF50` | x12 | 0.00999 to 0.02499 | `[78B0]` air_mass_sum_since_start | `0x0353BC` ctl7904_gain_and_window_select | `[78D0]` |
| `0x0ACF64` | x9 | 0.00301 to 0.03 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78D4]`, `[78DC]` |
| `0x0ACF78` | x9 | 0.007 to 0.03 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78E0]` |
| `0x0ACF8C` | x12 | -0.02499 to -0.02 | `[78B0]` air_mass_sum_since_start | `0x0353BC` ctl7904_gain_and_window_select | `[78CC]` |
| `0x0ACFA0` | x12 | 0.00999 to 0.02499 | `[78B0]` air_mass_sum_since_start | `0x0353BC` ctl7904_gain_and_window_select | `[78D0]` |
| `0x0ACFC8` | x5 | 0.01199 to 0.015 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78E0]` |
| `0x0ACFDC` | x9 | 0.0007 to 0.00301 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78D4]`, `[78DC]` |
| `0x0ACFF0` | x9 | 0.0007 to 0.00301 | `[7920]` | `0x0353BC` ctl7904_gain_and_window_select | `[78E0]` |
| `0x0AD054` | x16 | 0 to 2.9e+04 | `[6354]` coolant_temp_70_on_fault | `0x034EC8` ctl7904_init | `[78B0]` air_mass_sum_since_start |
| `0x0AD0F0` | x16 | 11.6 to 81 | `[7A34]` | `0x03700A` hot_enrichment_gates | `[7A3C]` |
| `0x0AD168` | x7 | 0 to 1 | `[63F8]` engine_load | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD17C` | x7 | 0.3 to 1 | `[63F8]` engine_load | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD1A4` | x7 | 0.5 to 1 | `[63F8]` engine_load | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B94]` blk7B7C_out_O2 |
| `0x0AD1B8` | x7 | 0 to 1 | `[6350]` coolant_temp | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD1CC` | x7 | 1 to 2 | `[6350]` coolant_temp | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B90]` blk7B7C_out_O1 |
| `0x0AD1F4` | x7 | 1 to 1.5 | `[6350]` coolant_temp | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B8C]` blk7B7C_sum_S, `[7B94]` blk7B7C_out_O2 |
| `0x0AD230` | x7 | 0.00024 to 0.00073 | `[6624]` rpm | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B80]` blk7B7C_state_C |
| `0x0AD244` | x7 | 0.00012 to 0.00024 | `[6624]` rpm | `0x038E64` edge_seeded_hold_decay_block_7B7C | `[7B88]` blk7B7C_state_D |
| `0x0AD26C` | x16 | 11.6 to 19.8 | `[6364]` intake_air_temp | `0x0399FE` write_7BE0_enable | returned to the caller |
| `0x0AD348` | x16 | 0.85 to 0.9499 | `[6364]` intake_air_temp | `0x039D1C`  | `[7BD8]`, `[7BDC]` cl_target_max |
| `0x0AD400` | x8 | 38 to 63 | `[6624]` rpm | `0x03AE6C` overrun_tier_comparator | a limit or count: compared, not added |
| `0x0AD420` | x16 | 1300 to 2300 | `[6350]` coolant_temp | `0x03C82E` gearbox_cut_amount | `[7D34]`, `[7D24]` |
| `0x0AD434` | x9 | 0 to 255 | worked out in the code | `0x03C972` gearbox_cut_pattern | `[7D42]`, `[7D28]` gearbox_cut_pattern_a |
| `0x0AD440` | x9 | 0 to 255 | worked out in the code | `0x03C516` torque_cut_pattern_flags | `[7D08]` torque_cut_pattern_7D08, `[7D0A]` |
| `0x0AD464` | x7 | 0.8 to 5.4 | `[6624]` rpm | `0x037710` per_cyl_addend_7A78 | `[7AA8]`, `[7A9C]` |
| `0x0AD524` | 7x5 | 0.5469 to 1 | `[6624]` rpm x `[6350]` coolant_temp | `0x02FAD4` cranking_rpm_factor_72F0 | `[72F0]` |
| `0x0AD540` | 7x5 | 0.5469 to 1 | `[6624]` rpm x `[6350]` coolant_temp | `0x02FAD4` cranking_rpm_factor_72F0 | `[72F0]` |
| `0x0AD594` | 4x5 | 1 to 1.812 | `[6898]` atm_pressure_current x `[6354]` coolant_temp_70_on_fault | `0x0304BE` post_start_addend_7354 | `[7354]` post_start_addend_a |
| `0x0AD5CC` | 4x5 | 1 to 1.812 | `[6898]` atm_pressure_current x `[6354]` coolant_temp_70_on_fault | `0x03082E` post_start_addend_7374 | `[7374]` post_start_addend_b |
| `0x0AD63C` | 10x16 | 0 to 0.03125 | worked out in the code x `[6354]` coolant_temp_70_on_fault | `0x033FCE` cl_target_warmup_limit_7800 | `[77FC]`, `[7800]` cl_target_warmup_limit |
| `0x0AD658` | 10x16 | 0 to 1 | `[63F8]` engine_load x `[6624]` rpm | `0x033FCE` cl_target_warmup_limit_7800 | `[77FC]`, `[7800]` cl_target_warmup_limit |
| `0x0AD7A8` | 12x10 | 0 to 0.2969 | `[8E38]` sai_coolant_at_start x worked out in the code | `0x039F42`  | `[7BF0]`, `[7BE4]` air_pump_fuel |
| `0x0AD7C4` | 16x15 | 0 to 8 | `[5D5C]` x `[5E64]` | `0x03C82E` gearbox_cut_amount | `[7D38]`, `[7D24]` |
| `0x0AD7F4` | 3x16 | 1 to 12.11 | `[6350]` coolant_temp x `[620C]` manifold_pressure | `0x030C38` transient_residual_writer | `[73BC]`, `[73B4]` |
| `0x0AD810` | 3x16 | 1 to 12.11 | `[6350]` coolant_temp x `[620C]` manifold_pressure | `0x030C38` transient_residual_writer | `[73BC]`, `[73B4]` |
| `0x0AD82C` | 3x16 | 1 to 12.11 | `[6350]` coolant_temp x `[620C]` manifold_pressure | `0x030C38` transient_residual_writer | `[73BC]`, `[73B4]` |
| `0x0AD864` | 9x8 | 2 to 8.75 | `[63C4]` mass_airflow_gps x `[6624]` rpm | `0x031DB4` afc_model_operating_point | `[76F0]` afc_model_factor_76F0 |
| `0x0AD8D4` | 10x11 | -0.15 to -0.008 | `[63F8]` engine_load x `[6624]` rpm | `0x033CC0` cl_target_load_table | returned to the caller |
| `0x0AD90C` | 12x13 | -0.15 to -0.00475 | `[63F8]` engine_load x `[6624]` rpm | `0x033CC0` cl_target_load_table | returned to the caller |
| `0x0AD944` | 2x16 | 400 to 4250 | `[6354]` coolant_temp_70_on_fault x `[6368]` | `0x034F94` enable_gate_7912 | `[793C]` |
| `0x0AD960` | 15x12 | 390.5 to 866.2 | `[63F8]` engine_load x `[6624]` rpm | `0x036848`  | `[79A4]` exhaust_temp_estimate, `[79A8]` exhaust_temp_estimate_slow |
| `0x0AD97C` | 15x12 | 390.5 to 1138 | `[63F8]` engine_load x `[6624]` rpm | `0x036848`  | `[79A4]` exhaust_temp_estimate, `[79A8]` exhaust_temp_estimate_slow |
| `0x0AD998` | 13x12 | 0.01953 to 0.07422 | worked out in the code x worked out in the code | `0x036008` ol_gate_init | `[79A4]`, `[79A8]` thermal model |
| `0x0AD998` | 13x12 | 0.01953 to 0.07422 | `[63F8]` engine_load x `[6624]` rpm | `0x036848`  | `[79A4]`, `[79A8]` thermal model |
| `0x0AD9B4` | 13x12 | 0.01172 to 0.1094 | `[63F8]` engine_load x `[6624]` rpm | `0x036848`  | `[79A4]` exhaust_temp_estimate, `[79A8]` exhaust_temp_estimate_slow |
| `0x0AD9EC` | 7x10 | 0.9 to 1.6 | `[65FC]` vehicle_speed_kmh x `[6624]` rpm | `0x036F76` hot_enrichment_load_gate_7A28 | `[7A24]` hot_enrich_load_gate_block, `[7A28]` |
| `0x0ADAAC` | x16 | -20 to 20.08 | `[6350]` coolant_temp | `0x03ED56` cap_load_value_7ECC | `[7ECC]` timing_cap_A_load |
| `0x0ADAC0` | x5 | -2.07 to 8.125 | `[6624]` rpm | `0x03ED56` cap_load_value_7ECC | `[7ED0]`, `[7ECC]` timing_cap_A_load |
| `0x0ADAD4` | x5 | 0.03906 to 8.125 | `[6624]` rpm | `0x03ED56` cap_load_value_7ECC | `[7ED0]`, `[7ECC]` timing_cap_A_load |
| `0x0ADAE8` | x5 | 4.961 to 28.16 | `[6624]` rpm | `0x03ED56` cap_load_value_7ECC | `[7ED0]`, `[7ECC]` timing_cap_A_load |
| `0x0ADAFC` | x8 | 0.03906 to 68.95 | worked out in the code | `0x03F00C` logged_timing_bounds | never: only from 12000 rpm (item 118) |
| `0x0ADB10` | x16 | 7.383 to 20.04 | `[620C]` manifold_pressure | `0x03F00C` logged_timing_bounds | `[7EC8]` clutch_lift_retard_deg |
| `0x0ADBB0` | x16 | 0.03906 to 8.125 | `[6350]` coolant_temp | `0x03FCA2` closed_throttle_base_timing_7F18 | `[7F18]`, `[7F38]` |
| `0x0ADD90` | x16 | 75 to 100 | `[6354]` coolant_temp_70_on_fault | `0x040AF6` timing_integrator_bound_factors | `[7FB8]` bound_taper_7FB8 |
| `0x0ADDA4` | x16 | 75 to 100 | `[6354]` coolant_temp_70_on_fault | `0x040AF6` timing_integrator_bound_factors | `[7FB8]` bound_taper_7FB8 |
| `0x0ADDE0` | x7 | 0 to 1 | `[6624]` rpm | `0x0415B8` ramp_state_machine_8000 | factor on the target of the timing ramp `[8000]` in state 1 (item 1133) |
| `0x0ADE08` | x16 | -24.96 to 0 | `[6350]` coolant_temp | `0x041BE4` cut_exit_retard_8028 | `[8020]` cut_exit_retard_state, `[8028]` cut_exit_retard_term |
| `0x0ADE1C` | x7 | -20.04 to 0 | `[5E64]` | `0x041E00` write_803C_requested_retard | `[8044]`, `[803C]` |
| `0x0ADE30` | x13 | 1.055 to 49.92 | `[6624]` rpm | `0x041E00` write_803C_requested_retard | `[803C]` |
| `0x0ADE58` | x8 | -24.96 to -15.12 | `[8070]` | `0x042506`  | `[8060]` |
| `0x0ADE80` | x8 | -24.96 to -15.12 | `[8070]` | `0x042506`  | `[8060]` |
| `0x0ADEA8` | x8 | -24.96 to -15.12 | `[62F4]` plate_airflow_step | `0x042506`  | `[8060]` |
| `0x0ADED0` | x8 | -24.96 to -15.12 | `[8070]` | `0x042506`  | `[8060]` |
| `0x0ADEF8` | x8 | -24.96 to -15.12 | `[62F4]` plate_airflow_step | `0x042506`  | `[8060]` |
| `0x0ADF34` | x16 | 0.2969 to 1 | `[6350]` coolant_temp | `0x0429D2`  | `[806C]` |
| `0x0ADF48` | x16 | 0.2969 to 1 | `[6350]` coolant_temp | `0x0429D2`  | `[806C]` |
| `0x0AE0D8` | x16 | 0 to 7e+04 | `[6354]` coolant_temp_70_on_fault | `0x0415B8` ramp_state_machine_8000 | `[8014]` |
| `0x0AE0EC` | x16 | 0 to 176 | `[6354]` coolant_temp_70_on_fault | `0x0415B8` ramp_state_machine_8000 | `[801C]` |
| `0x0AE10C` | x7 | 0.05 to 0.08299 | `[6624]` rpm | `0x043D68` knock_gain_set | `[81C4]`, `[8100]` knock_spread_gain |
| `0x0AE140` | x16 | 300 to 500 | worked out in the code | `0x03E8DC` spark_mode_7E88 | `[7E80]`, `[7E78]` |
| `0x0AE14C` | x16 | 100 to 200 | worked out in the code | `0x03E8DC` spark_mode_7E88 | `[7E84]`, `[7E78]` |
| `0x0AE260` | x7 | -2.844 to 2.844 | `[6650]` | `0x043368` write_80DC_speed_change_term | `[80E0]` trend_term_0AE260_of_6650, `[80DC]` timing_addend_speed_deviation |
| `0x0AE278` | x18 | 35 to 50 | `[6624]` rpm | `0x043D68` knock_gain_set | `[4314]` knock_window_len_deg, `[8128]` knock_window_b |
| `0x0AE284` | x65 | 0 to 304 | `[4304]` knock_sample_v | `0x043782` knock_detector | `[8138]` knock_signal, `[813C]` knock_common_level |
| `0x0AE290` | x10 | 8 to 13 | `[6624]` rpm | `0x043782` knock_detector | `[8150]` knock_spread_now, `[818C]` knock_headroom_level |
| `0x0AE2D8` | x8 | 0.25 to 3.75 | `[3234]` iam | `0x04687A` flkc_raised_cell_count | `[82A4]`, `[829A]` |
| `0x0AE300` | 3x6 | 4.961 to 11.99 | `[63F8]` engine_load x `[6624]` rpm | `0x03FCA2` closed_throttle_base_timing_7F18 | `[7F18]`, `[7F1C]` |
| `0x0AE3A8` | 3x9 | -4.531 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE3C4` | 3x9 | -4.531 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE3E0` | 9x9 | -5.938 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE3FC` | 9x9 | -5.938 to 5.938 | worked out in the code x worked out in the code | `0x040528` idle_ign_offset_7F74_calc | idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`) |
| `0x0AE418` | 2x9 | -8.594 to 6.562 | `[6624]` rpm and `[6630]` rpm_lag_6630 x `[895C]` idle_speed_target_final | `0x040528` idle_ign_offset_7F74_calc | `[7F9C]`, `[7F74]` idle_ign_offset_7F74 |
| `0x0AE434` | 2x9 | -5.938 to 5 | `[6624]` rpm and `[6630]` rpm_lag_6630 x `[895C]` idle_speed_target_final | `0x040528` idle_ign_offset_7F74_calc | `[7F9C]`, `[7F74]` idle_ign_offset_7F74 |
| `0x0AE450` | 2x16 | 0 to 4.922 | `[6350]` coolant_temp x `[63F8]` engine_load | `0x0415B8` ramp_state_machine_8000 | `[8018]`, `[8004]` ramp_state_8004 |
| `0x0AE46C` | 6x16 | 0 to 20.04 | `[6350]` coolant_temp x `[63F8]` engine_load | `0x0415B8` ramp_state_machine_8000 | `[8018]`, `[8004]` ramp_state_8004 |
| `0x0AE488` | 2x8 | 0 to 1 | `[62DC]` throttle_plate_angle x worked out in the code | `0x0415B8` ramp_state_machine_8000 | factor on the target of the timing ramp `[8000]` in state 1 (item 1133) |
<!-- end fuel and ignition -->

## Sensors, cruise control, vapour valve, catalyst model (`0x011000`..`0x02DFFF`)

<!-- sensors, cruise, vapour, catalyst model -->
| Record | Size | Values | Read at (cell) | Reader | Moves first |
|---|---|---|---|---|---|
| `0x0AA760` | x16 | 30 to 75 | `[65FC]` vehicle_speed_kmh | `0x011EAA`  | `[5BEC]`, `[5C02]` |
| `0x0AA760` | x16 | 30 to 75 | `[65FC]` vehicle_speed_kmh | `0x012198` ac_pedal_cut_edge | `[5BEC]`, `[5C02]` |
| `0x0AA774` | x16 | 30 to 75 | `[65FC]` vehicle_speed_kmh | `0x01229E` ac_off_time | `[5BF0]`, `[5BD8]` ac_off_time_wanted |
| `0x0AA788` | x5 | 0.7656 to 1 | `[4130]` battery_voltage | `0x0129E6` front_o2_heater_mode | `[5C54]`, `[5C14]` front_heater_duty_smoothed |
| `0x0AA79C` | x5 | 60 to 100 | worked out in the code | `0x012B16` front_o2_heater_duty | not reached by the random runs; front sensor heater duty, one phase of its warm-up |
| `0x0AA7D8` | x12 | 0 to 125 | `[6354]` coolant_temp_70_on_fault | `0x0129E6` front_o2_heater_mode | `[5C6B]`, `[5C10]` front_heater_duty_wanted |
| `0x0AA80C` | x12 | 0 to 1626 | `[6368]` | `0x012F84` front_o2_dry_grams_wanted | `[5C3C]` front_o2_dry_grams |
| `0x0AA820` | x5 | 0 to 75 | worked out in the code | `0x012B16` front_o2_heater_duty | returned to the caller |
| `0x0AA834` | 17x18 | 0 to 1626 | `[6354]` coolant_temp_70_on_fault x `[6368]` | `0x012F84` front_o2_dry_grams_wanted | `[5C38]`, `[5C3C]` front_o2_dry_grams |
| `0x0AA850` | 29x11 | 0 to 1045 | `[6354]` coolant_temp_70_on_fault x `[63D0]` air_mass_since_start | `0x012FF4` front_o2_dry_grams_store | `[20B0]` front_o2_dry_grams_kept, `[20B4]` |
| `0x0AA86C` | 6x6 | 40 to 75 | `[6624]` rpm x `[63E8]` | `0x0129E6` front_o2_heater_mode | `[5C50]`, `[5C14]` front_heater_duty_smoothed |
| `0x0AA89C` (changed) | x16 | 0.2969 to 1.117 | `[6364]` intake_air_temp | `0x013D58` wastegate_duty | `[5CD4]`, which only an unused branch reads (item 126): no effect on boost |
| `0x0AAA0C` | x6 | 3500 to 5000 | `[65FC]` vehicle_speed_kmh | `0x015AD2` can_0x600_bit1_indicator | `[5E14]` |
| `0x0AAA20` | x10 | 0.2031 to 1 | `[6624]` rpm | `0x015AD2` can_0x600_bit1_indicator | `[5E18]`, `[5D24]` can_600_indicator_hold |
| `0x0AAA34` | x15 | 28 to 54 | `[6624]` rpm | `0x014E58` lookup_0AAA34_at_6624_to_5D90 | `[5D90]` addend_0AAA34_of_rpm, `[5E1C]` |
| `0x0AAA40` | x12 | 17.5 to 175 | `[6638]` | `0x015672` msg_rpm_near_resume_5DD9 | `[5E10]` |
| `0x0AAA4C` | x16 | 1500 to 3000 | `[63F8]` engine_load | `0x015820` shift_hint_rpm | `[5DC4]`, `[5DC8]` |
| `0x0AAA58` | x6 | 150 to 750 | `[7700]` afc_model_branch_flag | `0x015820` shift_hint_rpm | `[5DC8]`, `[5E38]` |
| `0x0AAAD4` | 3x3 | 200 to 500 | `[63F8]` engine_load x `[6624]` rpm | `0x015AD2` can_0x600_bit1_indicator | `[5DB0]` |
| `0x0AAB18` | x15 | -250 to 250 | `[6060]` cruise_speed_error | `0x01962C` hold_ctl_proportional_term_6090 | `[60C4]` |
| `0x0AAB2C` | x9 | 0.3999 to 2 | `[5FFC]` cruise_speed | `0x01962C` hold_ctl_proportional_term_6090 | `[60CC]`, `[6090]` hold_ctl_prop_term |
| `0x0AAB68` | x9 | 0.8008 to 6.001 | `[5FFC]` cruise_speed | `0x01991A` hold_ctl_gain_6078_integrator_6080 | `[6110]` |
| `0x0AAB7C` | x15 | -0.29 to 0.29 | `[6060]` cruise_speed_error | `0x01991A` hold_ctl_gain_6078_integrator_6080 | `[60E0]`, `[6080]` hold_ctl_integrator_U_rec |
| `0x0AAB90` | x9 | 0.3999 to 2 | `[5FFC]` cruise_speed | `0x01991A` hold_ctl_gain_6078_integrator_6080 | `[60E8]`, `[6080]` hold_ctl_integrator_U_rec |
| `0x0AAC04` | x10 | 0 to 100 | worked out in the code | `0x019F12` cruise_pedal_output_unused | never: mode byte `0x0C21AE` = 2 (item 332) |
| `0x0AAC10` | x10 | 0 to 100 | worked out in the code | `0x019F12` cruise_pedal_output_unused | never: mode byte `0x0C21AE` = 2 (item 332) |
| `0x0AAC28` | x3 | 10 to 13 | `[5FFC]` cruise_speed | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update | `[20C4]` hold_ctl_target_B_rec, `[20C8]` |
| `0x0AACD0` | 9x11 | 0.9995 to 5.501 | `[6054]` x `[6060]` cruise_speed_error | `0x019460` cruise_gain_climb | `[60F0]`, `[60A0]` |
| `0x0AACEC` | 5x5 | 1 to 1.5 | `[620C]` manifold_pressure x `[6624]` rpm | `0x01962C` hold_ctl_proportional_term_6090 | `[60D0]` hold_ctl_rec_AACEC_value, `[6090]` hold_ctl_prop_term |
| `0x0AAD08` | 6x11 | 7.046 to 261.5 | `[61B0]` x worked out in the code | `0x0196E6` cruise_road_load_power | `[6094]` cruise_road_load |
| `0x0AAD24` | 6x11 | 1.411 to 331.1 | `[61B0]` x worked out in the code | `0x0196E6` cruise_road_load_power | `[6094]` cruise_road_load |
| `0x0AAD5C` | 5x5 | 0 to 33 | `[5FFC]` cruise_speed x `[6054]` | `0x019720` cruise_target_step_power | `[60DC]`, `[6098]` |
| `0x0AAD78` | 9x11 | 0.9995 to 50 | `[6054]` x `[6060]` cruise_speed_error | `0x01991A` hold_ctl_gain_6078_integrator_6080 | `[60F4]`, `[6078]` hold_ctl_gain_G_rec |
| `0x0AAD94` | 11x7 | 0 to 100 | worked out in the code x worked out in the code | `0x019F12` cruise_pedal_output_unused | never: mode byte `0x0C21AE` = 2 (item 332) |
| `0x0AADB0` | 3x3 | 5 to 13 | `[5FFC]` cruise_speed and `[6134]` cruise_set_speed_lowest x `[5FFC]` cruise_speed | `0x01AF24` hold_ctl_setpoint_records_20CC_20C4_update | `[20C4]` hold_ctl_target_B_rec, `[20C8]` |
| `0x0AADCC` | 5x4 | 0.25 to 0.8 | `[5FFC]` cruise_speed x worked out in the code | `0x018DC0` cruise_speed_and_error | `[5FFC]` cruise_speed |
| `0x0AAE00` | x16 | 2.202 to 6.601 | `[6350]` coolant_temp | `0x0203DC` maf_window_sampler | `[6420]` maf_window_max, `[6424]` maf_window_min |
| `0x0AAE00` | x16 | 2.202 to 6.601 | `[6350]` coolant_temp | `0x020678` seed_airflow_load_and_clear_latch | `[6420]` maf_window_max, `[6424]` maf_window_min |
| `0x0AAE00` | x16 | 2.202 to 6.601 | `[6350]` coolant_temp | `0x020726` seed_and_clear_latch_if_65F6 | `[63C0]` maf_window_mid_gps, `[63C4]` mass_airflow_gps |
| `0x0AAE50` | x16 | 0.3 to 1.12 | `[6350]` coolant_temp | `0x01FE46` airflow_cap_load_and_lift_latch | `[6400]`, `[63F8]` engine_load |
| `0x0AAE50` | x16 | 0.3 to 1.12 | `[6350]` coolant_temp | `0x020678` seed_airflow_load_and_clear_latch | `[6400]`, `[6408]` |
| `0x0AAE50` | x16 | 0.3 to 1.12 | `[6350]` coolant_temp | `0x020726` seed_and_clear_latch_if_65F6 | `[6400]`, `[6408]` |
| `0x0AAE64` | x8 | 10 to 13 | `[6624]` rpm | `0x01FE46` airflow_cap_load_and_lift_latch | `[6404]` ffb_641C_threshold |
| `0x0AAECC` | x9 | 0.3708 to 1.378 | `[4130]` battery_voltage | `0x02528A` sai_pump_factors | `[68F0]` sai_battery_factor_68F0, `[68D0]` sai_expected_rise_on_68D0 |
| `0x0AAEE0` | x16 | 0.8286 to 1.114 | `[6364]` intake_air_temp | `0x02528A` sai_pump_factors | `[68F4]` sai_iat_factor_68F4, `[68D0]` sai_expected_rise_on_68D0 |
| `0x0AAEF4` | x8 | 0.5395 to 1 | `[2200]` pressure_ref_2200 | `0x02528A` sai_pump_factors | `[68F8]` sai_pressure_factor_68F8, `[68D0]` sai_expected_rise_on_68D0 |
| `0x0AAF08` | x21 | 0 to 740.3 | `[224C]` sai_learned_rise_224C and `[68F0]` sai_battery_factor_68F0 | `0x025660` sai_flow_model | `[68D4]` sai_flow_68D4, `[68D8]` sai_air_mass_flow_68D8 |
| `0x0AAF1C` | x4 | 0 to 2 | `[65FC]` vehicle_speed_kmh | `0x0258DE` outside_air_driving_gate | `[6924]`, `[691C]` |
| `0x0AAF28` | x4 | 0 to 0.00732 | `[63C4]` mass_airflow_gps | `0x025B28` outside_air_estimate | `[6920]`, `[2270]` outside_air_estimate_cell |
| `0x0AAF3C` | x2 | 901 to 1016 | worked out in the code | `0x01DA36` throttle_fine_top | `[624F]` throttle_fine_past_end |
| `0x0AAF48` | x16 | 210 to 1240 | `[6354]` coolant_temp_70_on_fault | `0x026650`  | returned to the caller |
| `0x0AAF5C` | x16 | 210 to 1240 | `[6354]` coolant_temp_70_on_fault | `0x026698` clear_69E6_69E7 | returned to the caller |
| `0x0AAF70` | x16 | 540 to 1.83e+04 | `[6354]` coolant_temp_70_on_fault | `0x0266E0` purge_warmup_latch | `[69E8]` purge_warmup_done |
| `0x0AAF84` | x15 | 13.64 to 57.3 | `[6624]` rpm | `0x024EE8` atm_estimate_wide_open | `[68AC]` |
| `0x0AAF98` | x2 | 0.005 to 0.5 | `[68A4]` plate_pressure_drop | `0x024DE8` atm_estimate_update | `[68A8]`, `[2240]` atm_pressure_estimate |
| `0x0AAFAC` | x10 | 0.04688 to 1 | `[4150]` rpm_last_180deg | `0x0232A6` copy_speed_4150_to_6624_and_lags | `[6794]` rec8_rpm_lag_k_0AAFAC, `[6798]` |
| `0x0AAFB8` | x7 | 0 to 0.156 | `[6624]` rpm | `0x0209DC` tumble_valve_positions | `[6484]`, `[21B4]` |
| `0x0AAFC4` | x7 | 0 to 0.312 | `[6624]` rpm | `0x0209DC` tumble_valve_positions | `[6488]`, `[21BC]` tumble_valve_open_end_1 |
| `0x0AB03C` | 31x15 | 0 to 100 | `[6624]` rpm x `[62DC]` throttle_plate_angle | `0x024EE8` atm_estimate_wide_open | `[68A4]` plate_pressure_drop |
| `0x0AB058` | 7x9 | 0 to 100 | `[6624]` rpm x `[62DC]` throttle_plate_angle | `0x01F5F2`  | `[62F4]` plate_airflow_step, `[62FC]` |
| `0x0AB074` | 2x11 | 0 to 300 | `[6624]` rpm and `[895C]` idle_speed_target_final x `[6354]` coolant_temp_70_on_fault | `0x023BA4` start_stumble_detect | `[6806]`, `[67F0]` start_stumble_passes |
| `0x0AB088` | 5x4 | 0.725 to 1.395 | `[2200]` pressure_ref_2200 x `[6364]` intake_air_temp | `0x025660` sai_flow_model | `[68FC]` sai_air_density_68FC, `[68D8]` sai_air_mass_flow_68D8 |
| `0x0AB140` | x8 | 0 to 0.3496 | `[620C]` manifold_pressure | `0x026FA8` afl_limit_inputs_6A30 | `[6A00]` one_plus_afl_x_tbl0AB140, `[6A30]` |
| `0x0AB21C` | x14 | 0 to 0.8177 | `[6A18]` intake_vacuum | `0x027032`  | `[6A0C]`, `[6A08]` |
| `0x0AB26C` | 5x7 | 0 to 0.7861 | `[6A18]` intake_vacuum x worked out in the code | `0x027408` purge_valve_test | `[69F4]` |
| `0x0AB26C` | 5x7 | 0 to 0.7861 | `[6A18]` intake_vacuum x worked out in the code | `0x027478` purge_step2_fixed | `[69F4]` |
| `0x0AB26C` | 5x7 | 0 to 0.7861 | `[6A18]` intake_vacuum x `[A53C]` p0441_valve_wanted | `0x027498` purge_step10_test | `[69F4]` |
| `0x0AB26C` | 5x7 | 0 to 0.7861 | `[6A18]` intake_vacuum x `[ACB8]` | `0x0274B8` purge_step11_test | `[69F4]` |
| `0x0AB288` | 13x13 | 0.05338 to 1 | `[620C]` manifold_pressure and `[6898]` atm_pressure_current x `[6A0C]` | `0x027538`  | `[69F0]` vapour_valve_share |
| `0x0AB41C` | x16 | 0 to 15 | `[6350]` coolant_temp | `0x02B334` cold_start_monitor_enables | `[6BB8]` idle_after_start_wait |
| `0x0AB4E0` | x12 | -800 to 200 | `[6B4C]` | `0x02ACD4` catalyst_heat_estimate | `[6B38]`, `[6B90]` |
| `0x0AB4F4` | x9 | 0.85 to 1 | worked out in the code | `0x02ACD4` catalyst_heat_estimate | `[6B90]`, `[6B30]` catalyst_heat_est |
| `0x0AB674` | x8 | 0 to 50 | worked out in the code | `0x02B68E` p050e_input_filters | `[6BC4]` |
| `0x0AB688` | x10 | 71 to 200 | `[6354]` coolant_temp_70_on_fault | `0x02B7C0` p050e_heat_check | `[6BCC]` |
| `0x0ABF54` | 2x11 | -300 to -150 | `[6350]` coolant_temp x worked out in the code | `0x02B940` p050a_idle_check | `[6BD0]` p050a_low_rpm_sum, `[6C10]` |
| `0x0AB688` | x10 | 71 to 200 | `[6354]` coolant_temp_70_on_fault | `0x02B7C0` p050e_counter | `[6BCC]` |
| `0x0ABF54` | 2x11 | -300 to -150 | `[6350]` coolant_temp x worked out in the code | `0x02B940` p050a_counter | `[6BD0]` p050a_idle_good_ms, `[6C10]` |
| `0x0AF450` | x16 | 0 to 65 | `[5EC0]` fuel_sender_ohms and `[638C]` | `0x01FA9C` fuel_level_litres | `[6374]` fuel_level_now |
<!-- end sensors, cruise, vapour, catalyst model -->

## Throttle, idle, cams, map switching (`0x047000`..`0x06FFFF`)

<!-- throttle, idle, cams, map switching -->
| Record | Size | Values | Read at (cell) | Reader | Moves first |
|---|---|---|---|---|---|
| `0x0AAE00` | x16 | 2.202 to 6.601 | `[6350]` coolant_temp | `0x067034` front_o2_monitor_init | `[9358]` front_o2_airflow_smooth |
| `0x0AB9E8` | x2 | 0 to 4 | `[93A0]` o2mon_movement | `0x06A61C` front_o2_verdict | returned to the caller |
| `0x0ABBBC` | x8 | 5.864 to 11.65 | `[65FC]` vehicle_speed_kmh | `0x06F6E2` dtc_P1449_tank_pressure_jump | `[96B8]`, `[24F4]` |
| `0x0ABED0` | 5x4 | 0 to 21 | `[9454]` x `[9458]` | `0x06A2E0` front_o2_test_delay_average | `[949A]`, `[94A0]` front_o2_delay_b |
| `0x0ACF64` | x9 | 0.00301 to 0.03 | `[63CC]` airflow_smoothed_63CC | `0x066626` ctl7904_window_edges_copy | `[9314]` ctl7904_window_low |
| `0x0ACF78` | x9 | 0.007 to 0.03 | `[63CC]` airflow_smoothed_63CC | `0x066626` ctl7904_window_edges_copy | `[9318]` ctl7904_window_high |
| `0x0AE774` | 2x2 | -21 to 40 | `[4130]` battery_voltage x `[6210]` manifold_pressure_minus_outside | `0x04B970` fuel_pump_start_value | `[8360]` fuel_pump_flow_lph |
| `0x0AE774` | 2x2 | -21 to 40 | `[4130]` battery_voltage x `[6210]` manifold_pressure_minus_outside | `0x04BDAA` fuel_pump_step_by_flow | a limit or count: compared, not added |
| `0x0AE788` | 2x2 | -58.54 to 21.46 | `[4130]` battery_voltage x `[6210]` manifold_pressure_minus_outside | `0x04BDAA` fuel_pump_step_by_flow | returned to the caller |
| `0x0AE79C` | x10 | 15 to 100 | `[65FC]` vehicle_speed_kmh | `0x04F6E8`  | `[8588]`, `[86D0]` |
| `0x0AE7B0` | x10 | 45 to 110 | `[65FC]` vehicle_speed_kmh | `0x04F6E8`  | `[858C]`, `[86D4]` |
| `0x0AE7D8` | x20 | 0.09375 to 1 | worked out in the code | `0x051EF4` idle_feedback_candidate_and_tracking | `[899C]` idle_feedback_tracking_state, `[89D8]` |
| `0x0AE800` | x10 | 0.102 to 1 | `[62F8]` plate_opening_above_idle_plate | `0x0553C4` air_term_8BF4_carry_over | `[8C04]`, `[8BFC]` |
| `0x0AE814` | x10 | 0 to 1 | `[62F8]` plate_opening_above_idle_plate | `0x0553C4` air_term_8BF4_carry_over | `[8C00]`, `[8C04]` |
| `0x0AE83C` | x15 | -18 to 381 | `[8C6C]` | `0x055A74` torque_cap_feedback | `[8C60]` torque_cap_feedback_p |
| `0x0AE850` | x4 | 3.347e+04 to 3.354e+04 | worked out in the code | `0x05721E`  | `[8D1E]`, `[8D22]` servo_p_gain_hold |
| `0x0AE85C` | x4 | 3.373e+04 to 3.405e+04 | worked out in the code | `0x05721E`  | `[8D20]`, `[8D44]` |
| `0x0AE868` | x4 | 3.277e+04 to 3.506e+04 | worked out in the code | `0x05735A`  | `[8D2E]` |
| `0x0AE874` | x6 | 224 to 597 | `[6598]` supply_volts_4034 | `0x0577E6`  | `[8D3A]` servo_output |
| `0x0AE8A0` | x16 | 18 to 35 | `[6350]` coolant_temp | `0x04FD8E` idle_air_demand_limits | `[87C8]` idle_air_demand_ceiling |
| `0x0AE9CC` | x16 | 2.64 to 17 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[886C]` |
| `0x0AE9CC` | x16 | 2.64 to 17 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88E4]`, `[886C]` |
| `0x0AE9E0` | x16 | 2.64 to 17 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[886C]` |
| `0x0AE9E0` | x16 | 2.64 to 17 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88E4]`, `[886C]` |
| `0x0AEA08` | x16 | 2.499 to 13 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[8820]` |
| `0x0AEA08` | x16 | 2.499 to 13 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88D0]`, `[8820]` |
| `0x0AEA1C` | x16 | 2.499 to 13 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[8820]` |
| `0x0AEA1C` | x16 | 2.499 to 13 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88D0]`, `[8820]` |
| `0x0AEA30` | x16 | 3 to 14.5 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[8864]` |
| `0x0AEA30` | x16 | 3 to 14.5 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88E0]`, `[8864]` |
| `0x0AEA44` | x16 | 3 to 14.5 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[8864]` |
| `0x0AEA44` | x16 | 3 to 14.5 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88E0]`, `[8864]` |
| `0x0AEA58` | x16 | 2.901 to 13 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[8818]` |
| `0x0AEA58` | x16 | 2.901 to 13 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88CC]`, `[8818]` |
| `0x0AEA6C` | x16 | 2.901 to 13 | `[6350]` coolant_temp | `0x0500E8` base_idle_air_cells_seed | `[8818]` |
| `0x0AEA6C` | x16 | 2.901 to 13 | `[6350]` coolant_temp | `0x050222` base_idle_air_by_coolant_87E8 | `[88CC]`, `[8818]` |
| `0x0AEAD0` | x4 | 0 to 5.2 | `[65FC]` vehicle_speed_kmh | `0x0508AA` min_idle_air_floor_88EC | `[88F0]`, `[88EC]` min_idle_air_floor |
| `0x0AEAF8` | x16 | 0.1999 to 0.3006 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8928]`, `[8978]` |
| `0x0AEB0C` | x16 | 2.499 to 3.999 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8928]`, `[8978]` |
| `0x0AEB34` | x16 | 700 to 1700 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8920]` idle_target_base, `[8924]` |
| `0x0AEB5C` | x16 | 700 to 1700 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8920]` idle_target_base, `[8924]` |
| `0x0AEB84` | x16 | 700 to 1350 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8920]` idle_target_base, `[8924]` |
| `0x0AEB98` | x16 | 700 to 1350 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8920]` idle_target_base, `[8924]` |
| `0x0AEBAC` | x16 | 700 to 1700 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8928]`, `[892C]` |
| `0x0AEBC0` | x16 | 700 to 1700 | `[6350]` coolant_temp | `0x050E0C` idle_target_state_table_floors | `[8928]`, `[892C]` |
| `0x0AEBFC` | x7 | 0 to 850 | `[9168]` cam_position_ch1_f32 | `0x051400`  | `[8968]` idle_target_by_cams |
| `0x0AEC4C` | x6 | 2.56 to 9.052 | `[89B0]` idle_speed_aim | `0x051D70` idle_wanted_manifold_pressure | `[89C0]`, `[89BC]` |
| `0x0AEC60` | x20 | 40.04 to 400 | worked out in the code | `0x051C6A` idle_steady_clock | `[89F4]`, `[89E8]` idle_steady_passes |
| `0x0AEC74` | x9 | -0.9994 to 0.9994 | `[8924]` and `[8964]` | `0x053124` idle_air_target_offset | `[8A54]` |
| `0x0AECB0` | x16 | 0.5493 to 7.5 | `[6350]` coolant_temp | `0x0536BC` idle_air_in_gear_at | `[8A90]`, `[8AA8]` |
| `0x0AECC4` | x16 | 1.5 to 10 | `[6350]` coolant_temp | `0x0536BC` idle_air_in_gear_at | `[8A94]` |
| `0x0AECD8` | x16 | 0.00458 to 0.00763 | `[6350]` coolant_temp | `0x0536BC` idle_air_in_gear_at | `[8AAC]`, `[8A94]` |
| `0x0AECEC` | x16 | 38 to 63 | `[6350]` coolant_temp | `0x0536BC` idle_air_in_gear_at | `[8AA2]`, `[8A8C]` idle_air_in_gear_at_cell |
| `0x0AECF8` | x16 | 0 to 0.5005 | `[6350]` coolant_temp | `0x053A76` idle_air_8E46 | `[8AD4]`, `[8ADC]` |
| `0x0AED20` | x16 | 0 to 2.4 | `[6350]` coolant_temp | `0x053C44` after_start_air_warm_load | `[8AE8]` |
| `0x0AED34` | x16 | 0.96 to 0.99 | `[6350]` coolant_temp | `0x053C7E` after_start_air_warm_fade | `[8AE8]` |
| `0x0AED48` | x16 | 2.499 to 20 | `[6350]` coolant_temp | `0x053CEA` after_start_air_load | `[8AEC]` |
| `0x0AED5C` | x16 | 2.499 to 8 | `[6350]` coolant_temp | `0x053CEA` after_start_air_load | `[8AEC]` |
| `0x0AED70` | x16 | 1.75 to 12 | `[6350]` coolant_temp | `0x053CEA` after_start_air_load | `[8AEC]` |
| `0x0AED84` | x16 | 1.75 to 7.5 | `[6350]` coolant_temp | `0x053CEA` after_start_air_load | `[8AEC]` |
| `0x0AED98` | x16 | 2.499 to 8 | `[6350]` coolant_temp | `0x053CEA` after_start_air_load | `[8AEC]` |
| `0x0AEDAC` | x16 | 1.75 to 7.5 | `[6350]` coolant_temp | `0x053CEA` after_start_air_load | `[8AEC]` |
| `0x0AEDC0` | x16 | 0 to 125 | `[6354]` coolant_temp_70_on_fault | `0x053D78` after_start_air_fade | `[8AEC]` |
| `0x0AEDCC` | x16 | 0.99 to 0.992 | `[6350]` coolant_temp | `0x053D78` after_start_air_fade | `[8AF0]`, `[8AEC]` |
| `0x0AEDE0` | x16 | 0.97 to 0.99 | `[6350]` coolant_temp | `0x053D78` after_start_air_fade | `[8AF0]`, `[8AEC]` |
| `0x0AEE08` | x16 | 0.98 to 0.99 | `[6350]` coolant_temp | `0x053D78` after_start_air_fade | `[8AF0]`, `[8AEC]` |
| `0x0AEE1C` | x9 | 0 to 1.75 | worked out in the code | `0x054CA2` anti_stall_air_calc | `[8B68]`, `[8B6C]` |
| `0x0AEE30` | x9 | 0 to 3 | worked out in the code | `0x054CA2` anti_stall_air_calc | not reached by the random runs; twin of `0x0AEE1C` while rpm falls |
| `0x0AEE44` | x10 | 0 to 0.00153 | worked out in the code | `0x054CA2` anti_stall_air_calc | `[8B70]`, `[8B74]` |
| `0x0AEE58` | x10 | 0 to 3 | worked out in the code | `0x054CA2` anti_stall_air_calc | not reached by the random runs; gear or neutral twin of `0x0AEE6C` |
| `0x0AEE6C` | x10 | 0 to 3 | worked out in the code | `0x054CA2` anti_stall_air_calc | `[8B78]` |
| `0x0AEE80` | x12 | 0 to 1 | `[6634]` rpm_change | `0x0553C4` air_term_8BF4_carry_over | `[8C08]`, `[8BF4]` |
| `0x0AEE94` | x12 | 0.00778 to 1 | `[6634]` rpm_change | `0x0553C4` air_term_8BF4_carry_over | `[8C08]`, `[8BF4]` |
| `0x0AEED0` | x16 | 2.119 to 6.2 | `[6350]` coolant_temp | `0x055716` idle_air_subtract_limit | `[8C3C]` |
| `0x0AEEE4` | x7 | 0 to 9.399 | worked out in the code | `0x055D10` throttle_rundown_target | never: switched off by byte `0x0D6188` = 1 |
| `0x0AEEF8` | x16 | 24 to 55 | `[6350]` coolant_temp | `0x055E5E` throttle_rundown_slow_enough | `[8C8E]` rundown_slow_enough |
| `0x0AEF18` | x6 | 0.002 to 0.1 | worked out in the code | `0x0550EE` idle_air_average_learn | `[8BE8]` |
| `0x0AEF30` | x6 | 0.001 to 0.1 | worked out in the code | `0x0550EE` idle_air_average_learn | `[8BE8]`, `[3464]` idle_air_average |
| `0x0AEF3C` | x8 | -0.7 to 3 | `[65FC]` vehicle_speed_kmh | `0x0552CE` speed_warmth_term | `[8BDC]`, `[8BD8]` |
| `0x0AEF48` | x6 | -0.2 to 0.2 | `[9000]` | `0x0552CE` speed_warmth_term | `[8BD8]` |
| `0x0AEF60` | x8 | 0.5 to 10 | `[6624]` rpm | `0x04F6E8`  | `[86C8]`, `[8590]` |
| `0x0AEF6C` | x5 | 1 to 3 | `[8584]` request_as_pedal_sport_map_out_8584 | `0x04F6E8`  | `[8590]`, `[86D8]` |
| `0x0AEF84` | x8 | 1 to 10 | `[6624]` rpm | `0x04F6E8`  | `[86CC]`, `[8594]` |
| `0x0AEF90` | x5 | 1 to 5 | `[8584]` request_as_pedal_sport_map_out_8584 | `0x04F6E8`  | `[8594]`, `[86DC]` |
| `0x0AEF9C` | x9 | 0.93 to 1 | `[895C]` idle_speed_target_final and `[89AC]` rpm_or_fast_lag_89AC | `0x051BCE` idle_speed_aim_path | `[89B4]`, `[89B0]` idle_speed_aim |
| `0x0AEFA8` | x10 | 0 to 2 | `[6624]` rpm | `0x052084` idle_feedback_term_limiter_8998 | a limit or count: compared, not added |
| `0x0AEFC0` | x16 | 0 to 180 | `[6350]` coolant_temp | `0x0536BC` idle_air_in_gear_at | `[8AB0]`, `[8ABD]` |
| `0x0AEFCC` | x16 | 250 to 400 | `[6350]` coolant_temp | `0x0536BC` idle_air_in_gear_at | `[8AB4]`, `[8ABE]` |
| `0x0AEFD8` | x16 | 0 to 0.3 | `[6350]` coolant_temp | `0x0536BC` idle_air_in_gear_at | `[8A8C]` idle_air_in_gear_at_cell, `[8AB8]` |
| `0x0AEFE4` | x6 | 10 to 100 | `[6624]` rpm | `0x054852` idle_air_speed_sag_term | `[8B54]` pullaway_line_lowest, `[8BAC]` pullaway_line_fall |
| `0x0AEFF0` | x6 | 10 to 50 | `[6624]` rpm | `0x054852` idle_air_speed_sag_term | `[8BB0]` pullaway_line_margin, `[8B50]` pullaway_rpm_line |
| `0x0AEFFC` | x10 | 0 to 10 | `[8B50]` pullaway_rpm_line | `0x054852` idle_air_speed_sag_term | `[8BB4]` pullaway_air_raw, `[8B5C]` idle_air_speed_sag_term_8B5C |
| `0x0AF008` | x11 | 1.477 to 3.204 | `[6350]` coolant_temp | `0x0558AC` idle_air_subtract_parts | `[8C28]` |
| `0x0AF014` | x11 | 1.477 to 3.204 | `[6350]` coolant_temp | `0x0558AC` idle_air_subtract_parts | `[8C28]` |
| `0x0AF020` | 6x8 | 0 to 1.898 | `[7FBC]` integ_7FBC and `[8000]` ramp_out_8000 x `[895C]` idle_speed_target_final | `0x053ED8` idle_air_timing_term | `[8B00]`, `[8B04]` |
| `0x0AF03C` | 6x8 | 0 to 1.898 | `[7FBC]` integ_7FBC and `[8000]` ramp_out_8000 x `[895C]` idle_speed_target_final | `0x053ED8` idle_air_timing_term | `[8B00]`, `[8B04]` |
| `0x0AF058` | 6x8 | 0 to 1.281 | `[7FBC]` integ_7FBC and `[8000]` ramp_out_8000 x `[895C]` idle_speed_target_final | `0x053ED8` idle_air_timing_term | `[8B00]`, `[8B04]` |
| `0x0AF074` | 6x8 | 0 to 1.281 | `[7FBC]` integ_7FBC and `[8000]` ramp_out_8000 x `[895C]` idle_speed_target_final | `0x053ED8` idle_air_timing_term | `[8B00]`, `[8B04]` |
| `0x0AF0E4` | 6x16 | 1 to 3.8 | `[6350]` coolant_temp x `[6354]` coolant_temp_70_on_fault | `0x053ED8` idle_air_timing_term | `[8B08]`, `[8B00]` |
| `0x0AF100` | 16x16 | 0 to 86 | `[6624]` rpm x `[5F5C]` rx_501_torque_request | `0x0554EC` plate_floor_8C14 | `[8C1C]`, `[8C14]` idle_air_plate_floor |
| `0x0AF11C` | 8x11 | -0.5462 to 3.277 | `[6350]` coolant_temp x `[6624]` rpm and `[895C]` idle_speed_target_final | `0x0558AC` idle_air_subtract_parts | `[8C2C]` |
| `0x0AF3C0` | x5 | 0 to 0.8 | `[6624]` rpm | `0x057FCC` rear_o2_heater_duty | `[8D84]`, `[8D9E]` rear_o2_heater_load_ok |
| `0x0AF3D4` | x16 | 0 to 61 | `[6354]` coolant_temp_70_on_fault | `0x057FCC` rear_o2_heater_duty | `[8D9C]`, `[8D80]` |
| `0x0AF3E0` | x16 | 50 to 99.2 | `[6354]` coolant_temp_70_on_fault | `0x057FCC` rear_o2_heater_duty | `[8D88]` |
| `0x0AF3F4` | x16 | 29.69 to 59.77 | `[6354]` coolant_temp_70_on_fault | `0x057FCC` rear_o2_heater_duty | `[8D8C]`, `[8D80]` |
| `0x0AF4C4` | 4x4 | 0.05 to 0.9 | `[63CC]` airflow_smoothed_63CC x `[63F8]` engine_load | `0x058944` front_afr_lag_share | `[8DE0]`, `[40E4]` front_afr_lag_share_cell |
| `0x0AF504` | x16 | 0 to 719 | `[6364]` intake_air_temp | `0x0596F8` sai_pump_time_limits | `[8E3C]` sai_pump_time_limit |
| `0x0AF510` | x16 | 0 to 313 | `[6364]` intake_air_temp | `0x0596F8` sai_pump_time_limits | `[8E3E]` |
| `0x0AF530` | x10 | -369 to -19 | `[6624]` rpm | `0x05A066` request_byte_8E65 | `[8E70]` |
| `0x0AF53C` | 11x10 | 0 to 2500 | `[8E38]` sai_coolant_at_start x `[2254]` sai_air_total_2254 | `0x0599FE` sai_valve_time_left | `[8E54]`, `[366A]` |
| `0x0AF550` | 11x9 | 5000 to 7.67e+04 | `[8E38]` sai_coolant_at_start x `[2254]` sai_air_total_2254 | `0x0599FE` sai_valve_time_left | `[8E4C]` |
| `0x0AF5E0` | x5 | 69.92 to 75 | worked out in the code | `0x060C04` tgv_command_from_cruise | not reached by the random runs; tumble valve motor duty `[9094]` |
| `0x0AF608` | x2 | 0 to 12.5 | `[645C]` u1_ratio_645C | `0x060C04` tgv_command_from_cruise | `[90D0]` |
| `0x0AF61C` | x2 | 0 to 12.5 | `[6458]` u0_ratio_6458 | `0x060C04` tgv_command_from_cruise | `[90CC]` |
| `0x0AF630` | x16 | 0 to 340 | `[90E8]` | `0x060ECC` cruise_condition_dwell | `[90F4]`, `[9116]` cruise_torque_ok_9116 |
| `0x0AF644` | x16 | 0 to 350 | `[90E8]` | `0x060ECC` cruise_condition_dwell | `[90F8]`, `[9116]` cruise_torque_ok_9116 |
| `0x0AF658` | x16 | 0 to 340 | `[90E8]` | `0x060ECC` cruise_condition_dwell | `[90F4]`, `[9116]` cruise_torque_ok_9116 |
| `0x0AF66C` | x16 | 0 to 350 | `[90E8]` | `0x060ECC` cruise_condition_dwell | `[90F8]`, `[9116]` cruise_torque_ok_9116 |
| `0x0AF680` | x16 | 0 to 340 | `[90E8]` | `0x060ECC` cruise_condition_dwell | `[90F4]`, `[9116]` cruise_torque_ok_9116 |
| `0x0AF694` | x16 | 0 to 350 | `[90E8]` | `0x060ECC` cruise_condition_dwell | `[90F8]`, `[9116]` cruise_torque_ok_9116 |
| `0x0AF6BC` | 4x3 | 0.809 to 1.99 | `[90E0]` cruise_decision_coolant x `[4130]` battery_voltage | `0x06089C` tgv_motor_duty_out | `[9098]`, `[90A4]` |
| `0x0AF7F4` | x13 | 0 to 0.00159 | `[92FC]` | `0x0633F8`  | `[92EC]`, `[92E4]` |
| `0x0AF808` | x13 | 0 to 0.00159 | `[92F8]` | `0x0633F8`  | `[92E8]`, `[92E0]` |
| `0x0AF81C` | x12 | 0 to 1.193 | `[91C4]` cam_duty_ch0_f32 | `0x063550`  | `[9300]`, `[9304]` |
| `0x0AF830` | 9x9 | -10.55 to 4.691 | worked out in the code x worked out in the code | `0x0627D8` cam_error_part_ch0 | `[91FC]` |
| `0x0AF84C` | 9x9 | -10.55 to 4.691 | worked out in the code x worked out in the code | `0x0627F2`  | `[9200]` |
| `0x0AF868` | 9x9 | -10.55 to 4.691 | worked out in the code x worked out in the code | `0x062840`  | `[9204]` |
| `0x0AF884` | 9x9 | -10.55 to 4.691 | worked out in the code x worked out in the code | `0x06285A`  | `[9208]` |
<!-- end throttle, idle, cams, map switching -->
