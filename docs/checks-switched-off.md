# Checks that are switched off by their number

105 comparisons that can only ever have one answer, because the number lies outside what the reading can be (corrections item 888). Made by `scripts/trace/emu_checks_switched_off.py`.

All of them are the same in the stock ROM: the car maker switched them off this way. None has a definition in ECUFlash. **Nothing here needs a change.** Use the page to rule a check out: a "never" here is not why something happened, and an "always" holds nothing back.

"Seen" = the comparison ran in the emulator over the whole range and never changed its answer. "Bytes" = read from the code only.

## Pedal, % (`0xFFFF64D8`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0CBDBC` | 0 | reading under the number: `injection_angle_by_valves_pedal_limit_1` | never | `0x02F2D8` | bytes |
| `0x0CBDC0` | 0 | reading under the number: `injection_angle_by_valves_pedal_limit_2` | never | `0x02F2D8` | seen |
| `0x0CC014` | 200 | reading under the number: `ol_delay_window_term_pedal_limit_high` | always | `0x0343CE` | seen |
| `0x0CC018` | 190 | reading under the number: `ol_delay_window_term_pedal_limit_low` | always | `0x0343CE` | seen |
| `0x0C14EC` | 120 | reading under the number: `sidrive_reset_count_pedal_limit` | always | `0x015DB6` | seen |
| `0x0C4230` | 105 | reading under the number: `purge_permission_bit7_pedal_limit_low` | always | `0x0268AE` | seen |
| `0x0C4234` | 110 | reading under the number: `purge_permission_bit7_pedal_limit_high` | always | `0x0268AE` | seen |

## Throttle opening, % (`0xFFFF62F8`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0CBDC4` | 0 | reading under the number: `injection_angle_by_valves_throttle_limit_1` | never | `0x02F2D8` | bytes |
| `0x0CBDC8` | 0 | reading under the number: `injection_angle_by_valves_throttle_limit_2` | never | `0x02F2D8` | seen |
| `0x0CBFE0` | 0 | reading under the number: `cl_target_part_zero_throttle_limit_1` | never | `0x033DBE` | bytes |
| `0x0CBFE4` | 0 | reading under the number: `cl_target_part_zero_throttle_limit_2` | never | `0x033DBE` | seen |
| `0x0D2A20` | 0 | reading under the number: `ignition_timing_sum_and_clamp_throttle_limit` | never | `0x03F368` | seen |

## Engine speed, rpm (`0xFFFF6624`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0CBF14` | 10000 | reading under the number: `afc_g2_predicate_rpm_limit_1` | always | `0x032D52` | seen |
| `0x0CBF18` | 11000 | reading under the number: `afc_g2_predicate_rpm_limit_2` | always | `0x032D52` | seen |
| `0x0CBF1C` | 12000 | reading under the number: `afc_g2_predicate_rpm_limit_3` | always | `0x032D52` | seen |
| `0x0CBF20` | 13000 | reading under the number: `afc_g2_predicate_rpm_limit_4` | always | `0x032D52` | seen |
| `0x0CBFD0` | 10000 | reading under the number: `cl_target_part_zero_rpm_limit_1` | always | `0x033DBE` | seen |
| `0x0CBFD4` | 10000 | reading under the number: `cl_target_part_zero_rpm_limit_2` | always | `0x033DBE` | seen |
| `0x0CBFD8` | 10000 | reading under the number: `cl_target_part_zero_rpm_limit_3` | always | `0x033DBE` | seen |
| `0x0CBFDC` | 10000 | reading under the number: `cl_target_part_zero_rpm_limit_4` | always | `0x033DBE` | seen |
| `0x0D2C20` | 0 | reading under the number: `overrun_term_gate_rpm_limit` | never | `0x041A02` | bytes |
| `0x0D2D54` | 12799.8 | reading under the number: `knock_gain_range_select_rpm_limit_1` | always | `0x043B7C` | seen |
| `0x0D2D58` | 12799.8 | reading under the number: `knock_gain_range_select_rpm_limit_2` | always | `0x043B7C` | seen |
| `0x0D2DEC` | 0 | reading under the number: `knock_probe_window_count_rpm_limit_1` | never | `0x044834` | seen |
| `0x0D2DF0` | 0 | reading under the number: `knock_probe_window_count_rpm_limit_2` | never | `0x044834` | seen |
| `0x0D2E50` | 8100 | reading under the number: `knock_probe_weight_rpm_limit_high` | always | `0x0450AE` | bytes |
| `0x0CC42C` | 0 | reading under the number: `plate_window_by_air_rpm_limit_1` | never | `0x0399FE` | bytes |
| `0x0CC4D0` | 10000 | reading under the number: `resume_rpm_threshold_with_adders_limit` | always | `0x03AB94` | seen |
| `0x0CC530` | 10000 | reading under the number: `speed_limit_rpm_limit` | always | `0x03BB6C` | seen |
| `0x0D2A28` | 0 | reading under the number: `ignition_timing_sum_and_clamp_rpm_limit_1` | never | `0x03F368` | bytes |
| `0x0D2A2C` | 0 | reading under the number: `ignition_timing_sum_and_clamp_rpm_limit_2` | never | `0x03F368` | bytes |
| `0x0D2AB8` | 0 | reading under the number: `clutch_lift_pull_trigger_rpm_limit` | never | `0x03EF58` | seen |
| `0x0D636C` | 8100 | reading under the number: `throttle_phase_wait_stop_rpm_limit_high` | always | `0x0567F6` | bytes |
| `0x0D6660` | 0 | reading under the number: `steering_air_request_rpm_limit_4` | never | `0x053248` | seen |
| `0x0D6664` | 0 | reading under the number: `steering_air_request_rpm_limit_5` | never | `0x053248` | seen |
| `0x0D6670` | 0 | reading under the number: `steering_air_request_rpm_limit_6` | never | `0x053248` | seen |
| `0x0D645C` | 10000 | reading under the number: `idle_air_sum_second_rpm_limit_low` | always | `0x04FEF2` | seen |
| `0x0D6460` | 11000 | reading under the number: `idle_air_sum_second_rpm_limit_high` | always | `0x04FEF2` | seen |
| `0x0D9E90` | 8500 | reading under the number: `cam_enable_limits_rpm_limit_3` | always | `0x0616F0` | bytes |
| `0x0D9E94` | 8600 | reading under the number: `cam_enable_limits_rpm_limit_4` | always | `0x0616F0` | bytes |
| `0x0D9EF8` | 8200 | reading under the number: `cam_target_from_maps_rpm_limit_high` | always | `0x062C42` | seen |
| `0x0D9F18` | 10000 | reading under the number: `cam_target_rpm_limit` | always | `0x06297E` | bytes |
| `0x0C30E8` | 10000 | reading over the number: `manifold_pressure_average_rpm_limit_low` | never | `0x01CF80` | seen |
| `0x0C30EC` | 11000 | reading over the number: `manifold_pressure_average_rpm_limit_high` | never | `0x01CF80` | seen |
| `0x0C31BC` | 10000 | reading over the number: `air_pump_pressure_rise_rpm_limit_1` | never | `0x021FE0` | seen |
| `0x0C31C0` | 10000 | reading over the number: `air_pump_pressure_rise_rpm_limit_2` | never | `0x021FE0` | bytes |
| `0x0C327C` | 11000 | reading under the number: `sai_cut_recent_flag_rpm_limit_high` | always | `0x0252D4` | seen |
| `0x0C3280` | 10000 | reading under the number: `sai_cut_recent_flag_rpm_limit_low` | always | `0x0252D4` | seen |
| `0x0C4220` | 0 | reading under the number: `purge_permission_bit7_rpm_limit_2` | never | `0x0268AE` | bytes |
| `0x0C4224` | 0 | reading under the number: `purge_permission_bit7_rpm_limit_3` | never | `0x0268AE` | seen |
| `0x0C4228` | 10000 | reading under the number: `purge_permission_bit7_rpm_limit_4` | always | `0x0268AE` | seen |
| `0x0C422C` | 11000 | reading under the number: `purge_permission_bit7_rpm_limit_5` | always | `0x0268AE` | seen |
| `0x0C4E70` | 10000 | reading under the number: `p0461_rpm_limit_1` | always | `0x07132C` | bytes |
| `0x0C4E80` | 10000 | reading under the number: `p0461_rpm_limit_2` | always | `0x07132C` | bytes |
| `0x0C50C0` | 0 | reading under the number: `vapour_pause_on_trim_rpm_limit` | never | `0x0724C8` | seen |
| `0x0C55F4` | 10000 | reading over the number: `air_valve_test_allowed_rpm_limit_high` | never | `0x06D95C` | bytes |
| `0x0C5684` | 10000 | reading under the number: `p0441_active_allowed_rpm_limit_high` | always | `0x08578C` | bytes |

## Coolant, C (`0xFFFF6350`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0CBF70` | 140 | reading under the number: `cl_target_step_on_enable_coolant_limit` | always | `0x033658` | bytes |
| `0x0D2C18` | 200 | reading over the number: `overrun_term_gate_coolant_limit` | never | `0x041A02` | seen |
| `0x0D2D00` | 200 | reading under the number: `timing_term_one_call_arm_coolant_limit` | always | `0x0430DC` | seen |
| `0x0CC30C` | -200 | reading under the number: `iat_ect_soak_filter_start_coolant_limit` | never | `0x037ABA` | seen |
| `0x0D2A4C` | 200 | reading under the number: `press_timing_cap_trigger_dead_coolant_limit` | always | `0x03EBD8` | seen |
| `0x0C33B0` | 200 | reading under the number: `plate_heat_correction_coolant_limit` | always | `0x01D540` | seen |
| `0x0C34D8` | 200 | reading over the number: `purge_warmup_latch_coolant_limit` | never | `0x0266E0` | seen |
| `0x0C3514` | 200 | reading under the number: `unused_block_conditions_coolant_limit_high` | always | `0x026410` | seen |
| `0x0C351C` | -100 | reading over the number: `unused_block_conditions_coolant_limit_low` | always | `0x026410` | bytes |
| `0x0C50BC` | 200 | reading under the number: `vapour_pause_on_trim_coolant_limit_high` | always | `0x0724C8` | seen |
| `0x0C542C` | 200 | reading under the number: `p0128_drive_counts_coolant_limit` | always | `0x08EDAA` | seen |

## Speed, km/h (`0xFFFF65FC`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0CBFE8` | 0 | reading under the number: `cl_target_part_zero_speed_limit` | never | `0x033DBE` | bytes |
| `0x0CBFEC` | 0 | reading under the number: `cl_target_test_part_speed_limit` | never | `0x033F9E` | seen |
| `0x0D2B4C` | 510 | reading under the number: `cold_start_retard_speed_limit_1` | always | `0x0410D4` | seen |
| `0x0D2BA8` | 510 | reading under the number: `cold_start_retard_speed_limit_2` | always | `0x0410D4` | seen |
| `0x0D2BEC` | 1000 | reading under the number: `timing_integrator_bound_factors_speed_limit` | always | `0x040AF6` | seen |
| `0x0D2D24` | 0 | reading under the number: `low_pulse_timing_count_speed_limit` | never | `0x04346E` | seen |
| `0x0CC360` | 0 | reading under the number: `idle_correction_permission_dead_speed_limit` | never | `0x03817C` | bytes |
| `0x0CC40C` | 0 | reading under the number: `post_cut_fuel_speed_limit` | never | `0x03988E` | bytes |
| `0x0CC4F8` | 500 | reading under the number: `rpm_banded_count_threshold_ladder_speed_limit` | always | `0x03AF88` | seen |
| `0x0CC61C` | 300 | reading under the number: `high_load_speed_limit_low` | always | `0x03A4FE` | bytes |
| `0x0CC620` | 301 | reading under the number: `high_load_speed_limit_high` | always | `0x03A4FE` | bytes |
| `0x0D2A24` | 0 | reading under the number: `ignition_timing_sum_and_clamp_speed_limit` | never | `0x03F368` | seen |
| `0x0D2ACC` | 0 | reading under the number: `closed_throttle_blend_weight_speed_limit_low` | never | `0x03FBBC` | bytes |
| `0x0D64D8` | 510 | reading under the number: `idle_target_state_table_floors_speed_limit_high` | always | `0x050E0C` | seen |
| `0x0D6588` | 300 | reading under the number: `idle_feedback_term_limiter_speed_limit_1` | always | `0x052084` | bytes |
| `0x0D6658` | 300 | reading under the number: `steering_air_request_speed_limit_high` | always | `0x053248` | seen |
| `0x0D66B0` | 300 | reading under the number: `idle_air_in_gear_at_speed_limit` | always | `0x0536BC` | seen |
| `0x0D9EFC` | 300 | reading under the number: `cam_target_from_maps_speed_limit_high` | always | `0x062C42` | seen |
| `0x0D9F0C` | 0 | reading under the number: `cam_target_speed_limit_1` | never | `0x06297E` | seen |
| `0x0D9F10` | 0 | reading under the number: `cam_target_speed_limit_2` | never | `0x06297E` | seen |
| `0x0D9F1C` | -10 | reading over the number: `cam_target_zero_standing_speed_limit` | always | `0x062A46` | seen |
| `0x0C0264` | 0 | reading under the number: `ac_brake_press_counts_speed_limit` | never | `0x0124F0` | seen |
| `0x0C0BB0` | 0 | reading under the number: `wastegate_duty_runner_speed_limit` | never | `0x01383C` | bytes |
| `0x0C5148` | 0 | reading under the number: `front_o2_data_conditions_speed_limit` | never | `0x067D18` | bytes |

## Load, g/rev (`0xFFFF63F8`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0D2C1C` | 0 | reading under the number: `overrun_term_gate_load_limit` | never | `0x041A02` | bytes |
| `0x0D2D0C` | 0 | reading under the number: `timing_term_one_call_arm_load_limit` | never | `0x0430DC` | seen |
| `0x0D2DF4` | 0 | reading under the number: `knock_probe_window_count_load_limit_1` | never | `0x044834` | bytes |
| `0x0D2DF8` | 0 | reading under the number: `knock_probe_window_count_load_limit_2` | never | `0x044834` | bytes |
| `0x0CC614` | 4.9 | reading under the number: `high_load_limit_low` | always | `0x03A4FE` | seen |
| `0x0CC618` | 5 | reading under the number: `high_load_limit_high` | always | `0x03A4FE` | bytes |
| `0x0C50C4` | 0 | reading under the number: `vapour_pause_on_trim_load_limit` | never | `0x0724C8` | seen |

## Intake air, C (`0xFFFF6364`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0CC308` | 200 | reading under the number: `iat_ect_soak_filter_start_intake_air_temp_limit` | always | `0x037ABA` | seen |

## Airflow, g/s (`0xFFFF63C4`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0CC484` | 0 | reading under the number: `cl_limit_flags_off_airflow_limit` | never | `0x039E6E` | seen |
| `0x0C3288` | 0 | reading under the number: `sai_cut_recent_flag_airflow_limit_low` | never | `0x0252D4` | bytes |
| `0x0C3524` | 0 | reading under the number: `airflow_counter_unused_limit_1` | never | `0x026512` | bytes |
| `0x0C3528` | 0 | reading under the number: `airflow_counter_unused_limit_2` | never | `0x026512` | seen |

## Outside pressure, mmHg (`0xFFFF6898`)

| Number | Value | Check | Answer | Routine | How |
|---|---|---|---|---|---|
| `0x0C4210` | 1000 | reading under the number: `purge_permission_bit7_outside_pressure_limit` | always | `0x0268AE` | bytes |
