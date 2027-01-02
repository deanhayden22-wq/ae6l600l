# Lookup tables with one value in every cell

228 tables without a definition in ECUFlash that hold one value, not 0, in every cell (corrections item 886). Made by `scripts/trace/emu_flat_tables.py`. Tables that are all 0: item 719.

The input of such a table does not matter as shipped. Stock, 20.19c and 20.19e hold the same value. **Nothing here needs an edit, and none was tried on the car.** If one is ever filled: follow the moved cell first, it is the next step, not the end effect.

"How" comes from doubling the value in the emulator: the cell holds the value itself, doubles with it (factor), or only changes at times. A factor of 1 does nothing now.

## Fuel, closed loop and learning

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0ABEE4` | 0.03 | mass_airflow_gps x rpm | - | - | `0x032204` |
| `0x0AC2E8` | 254 | worked out or not measured | [72D4] injection_angle_count_2 | - | `0x02F494` |
| `0x0AC2F4` | 255 | worked out or not measured | [72D5] injection_angle_count_3 | - | `0x02F494` |
| `0x0AC300` | 6 | worked out or not measured | [72D7] start_injection_crank_step_2 | - | `0x02F494` |
| `0x0AC3B8` | 0.8984 | coolant_temp | [7354] post_start_addend_a | factor | `0x0304BE` |
| `0x0AC3CC` | 1 | coolant_temp | [7354] post_start_addend_a | factor | `0x0304BE` |
| `0x0AC408` | 0.9766 | rpm_for_transient | [73F4] transient_t2 | factor | `0x030F02` |
| `0x0AC41C` | 1 | coolant_temp | [73E8] transient_airpressure_factor | handed over as it is | `0x030F02` |
| `0x0AC43C` | 1 | coolant_at_start | [7434] transient_mult_airpressure | handed over as it is | `0x03110C` |
| `0x0AC470` | 1 | coolant_temp | [76F4] afc_model_time_constant_coolant_part | handed over as it is | `0x031DB4` |
| `0x0AC524` | 5 | pulse_rule_7D68_copy | [787E] afc_lag_window_countdown | - | `0x034C18` |
| `0x0AC530` | 0.6787 | rear_trim_airflow | [7924] rear_o2_target_raw | handed over as it is | `0x035218` |
| `0x0AC804` | 500 | coolant_temp | [72A8] crank_end_rpm | handed over as it is | `0x02EF56` |
| `0x0AC8C4` | 6.554e+04 | coolant_temp | - | - | `0x02F57E` |
| `0x0ACBA4` | 1 | rpm | [73B4] transient_fuel_total | factor | `0x030C38` |
| `0x0ACBF4` | 1 | rpm | [73C8] transient_t2_rpm | handed over as it is | `0x030C38` |
| `0x0ACC1C` | 1 | coolant_temp | [73C0] transient_t3_coolant | handed over as it is | `0x030C38` |
| `0x0ACC30` | 1 | coolant_temp | [73C0] transient_t3_coolant | handed over as it is | `0x030C38` |
| `0x0ACC44` | 1 | coolant_temp | [73C0] transient_t3_coolant | handed over as it is | `0x030C38` |
| `0x0ACC58` | 1 | coolant_temp | [73C0] transient_t3_coolant | handed over as it is | `0x030C38` |
| `0x0ACC6C` | 1 | rpm | [73CC] transient_t3_rpm | handed over as it is | `0x030C38` |
| `0x0ACC80` | 1 | rpm | [73CC] transient_t3_rpm | handed over as it is | `0x030C38` |
| `0x0ACCE4` | 1 | wall_model_load_input | [73F4] transient_t2 | factor | `0x030F02` |
| `0x0ACCF8` | 1 | wall_model_load_input | [73F4] transient_t2 | factor | `0x030F02` |
| `0x0ACD0C` | 1 | wall_model_load_input | [73F8] transient_t3 | - | `0x030F02` |
| `0x0ACD20` | 1 | wall_model_load_input | [73F8] transient_t3 | - | `0x030F02` |
| `0x0ACD54` | 0.005005 | coolant_at_start | [7438] transient_mult_step_a | handed over as it is | `0x03110C` |
| `0x0ACD68` | 0.04501 | coolant_at_start | [743C] transient_mult_step_b | handed over as it is | `0x03110C` |
| `0x0ACDCC` | 0.605 | coolant_temp | [7446] transient_after_start_latch | - | `0x030C38` |
| `0x0ACDE0` | 1.21 | coolant_temp | [7446] transient_after_start_latch | - | `0x030C38` |
| `0x0ACE40` | 0.7 | coolant_temp | [772C] afc_bound_cap_table | handed over as it is | `0x0331C6` |
| `0x0ACE54` | 234 | worked out or not measured | - | - | `0x033AD4` |
| `0x0ACF14` | 0.0001068 | airflow_half_lag_32ms | [78C0] rear_trim_step_term | factor | `0x035340` |
| `0x0ACF28` | 0.1 | airflow_half_lag_32ms | [78C0] rear_trim_step_term | limit, or one part of several | `0x035340` |
| `0x0ACFB4` | 0.009003 | rear_trim_airflow | [78D4] ctl7904_gain_and_window_select_value | handed over as it is | `0x0353BC` |
| `0x0AD004` | -0.5 | airflow_half_lag_32ms | [78F0] rear_trim_controller_value | handed over as it is | `0x0355B8` |
| `0x0AD018` | 0.5 | airflow_half_lag_32ms | [78F4] rear_trim_controller_value_2 | handed over as it is | `0x0355B8` |
| `0x0AD02C` | -0.5 | airflow_half_lag_32ms | [78F0] rear_trim_controller_value | handed over as it is | `0x0355B8` |
| `0x0AD040` | 0.5 | airflow_half_lag_32ms | [78F4] rear_trim_controller_value_2 | handed over as it is | `0x0355B8` |
| `0x0AD068` | 0.001953 | rear_learn_maf | [7974] rear_learn_step_up | handed over as it is | `0x0359A4` |
| `0x0AD07C` | 0.001953 | rear_learn_maf | [7978] rear_learn_step_down | handed over as it is | `0x0359A4` |
| `0x0AD458` | 3000 | rpm | [745E] cl_hysteresis_b | - | `0x03161E` |
| `0x0AD4EC` | 180 | engine_load x rpm | [7278] injection_angle_by_valves_180 | limit, or one part of several | `0x02F2D8` |
| `0x0AD508` | 180 | engine_load x rpm | [7278] injection_angle_by_valves_180 | limit, or one part of several | `0x02F2D8` |
| `0x0AD5B0` | 1 | rpm x idle_speed_target_final | [7360] post_start_a_factor_2 | handed over as it is | `0x0304BE` |
| `0x0ADA5C` | -0.01 | rear_learn_load x rear_learn_rpm | [797C] rear_learn_band_low | handed over as it is | `0x0359A4` |
| `0x0ADA70` | 0.013 | rear_learn_load x rear_learn_rpm | [7980] rear_learn_band_high | handed over as it is | `0x0359A4` |

## Open loop, idle fuel and the cuts

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0AC6FC` | 1 | rpm | [7B4C] idle_balance_fuel_2 | factor | `0x038C50` |
| `0x0AC774` | 1 | coolant_temp | [7BF4] addend_7BE4_factor_1 | handed over as it is | `0x039F42` |
| `0x0AD0C4` | 6.554e+04 | mass_airflow_gps | [79EA] ol_delay_word_b | - | `0x036322` |
| `0x0AD0D0` | 6.554e+04 | mass_airflow_gps | [79EC] ol_delay_word_c | - | `0x036322` |
| `0x0AD104` | 1 | load_cell_delta | [7A48] vapour_fuel_share_lagged | limit, or one part of several | `0x03726A` |
| `0x0AD118` | -0.09998 | coolant_temp | [7B8C] blk7B7C_sum_S | handed over as it is | `0x038E64` |
| `0x0AD12C` | 0.09998 | coolant_temp | [7B8C] blk7B7C_sum_S | handed over as it is | `0x038E64` |
| `0x0AD140` | -0.09998 | coolant_temp | [7B8C] blk7B7C_sum_S | limit, or one part of several | `0x038E64` |
| `0x0AD190` | 1 | engine_load | [7B8C] blk7B7C_sum_S | limit, or one part of several | `0x038E64` |
| `0x0AD1E0` | 1 | coolant_temp | [7B8C] blk7B7C_sum_S | limit, or one part of several | `0x038E64` |
| `0x0AD208` | 0.09998 | rpm | [7B7C] blk7B7C_state_A | limit, or one part of several | `0x038E64` |
| `0x0AD21C` | 1 | rpm | [7B84] blk7B7C_state_B | limit, or one part of several | `0x038E64` |
| `0x0AD258` | 1 | coolant_at_start | [7BC0] rich_target_coolant_factor | handed over as it is | `0x03952C` |
| `0x0AD280` | 19.92 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD294` | 19.92 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD2A8` | 19.92 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD2BC` | 19.92 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD2D0` | 19.92 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD2E4` | 26.95 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD2F8` | 26.95 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD30C` | 26.95 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD320` | 26.95 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD334` | 26.95 | intake_air_temp | [7BD4] speed_change_limit_by_air | handed over as it is | `0x039B1E` |
| `0x0AD3C4` | 1 | coolant_at_start | [7C34] tipin_factor_d_state | handed over as it is | `0x03A5E4` |
| `0x0ADA40` | 4000 | engine_load x rpm | [7C08] misfire_flag_rpm | handed over as it is | `0x03A32E` |
| `0x0ADA84` | -20 | rpm | [7EF4] timing_floor_step_a | handed over as it is | `0x03F00C` |
| `0x0ADA98` | -20 | coolant_temp | [7EF8] timing_floor_step_b | handed over as it is | `0x03F00C` |
| `0x0ADB24` | 0.03906 | atm_pressure_current | [7F50] coast_timing_rpm_table | handed over as it is | `0x03FCA2` |
| `0x0AE2E4` | 29.92 | engine_load x rpm | [7F54] coast_timing_map | handed over as it is | `0x03FCA2` |

## Timing and knock

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0ADC28` | 1 | cold_start_retard | [7FA0] idle_timing_weight | handed over as it is | `0x040528` |
| `0x0ADC3C` | 20.04 | rpm | [7FB0] cold_retard_cruise_factor_lag | handed over as it is | `0x040AF6` |
| `0x0ADC50` | 20.04 | worked out or not measured | [7FB0] cold_retard_cruise_factor_lag | handed over as it is | `0x040AF6` |
| `0x0ADC64` | 20.04 | rpm | [7FB0] cold_retard_cruise_factor_lag | handed over as it is | `0x040AF6` |
| `0x0ADC78` | 20.04 | rpm | [7FB0] cold_retard_cruise_factor_lag | handed over as it is | `0x040AF6` |
| `0x0ADC8C` | 20.04 | rpm | [7FB0] cold_retard_cruise_factor_lag | handed over as it is | `0x040AF6` |
| `0x0ADCF0` | 20.04 | worked out or not measured | - | - | `0x040AF6` |
| `0x0ADD04` | 20.04 | worked out or not measured | [7FB0] cold_retard_cruise_factor_lag | handed over as it is | `0x040AF6` |
| `0x0ADD18` | 20.04 | worked out or not measured | - | - | `0x040AF6` |
| `0x0ADD2C` | 20.04 | rpm | [7FB0] cold_retard_cruise_factor_lag | handed over as it is | `0x040AF6` |
| `0x0ADDB8` | 1 | atm_pressure_current | [7FC4] timing_int_bound_1 | handed over as it is | `0x040AF6` |
| `0x0ADDCC` | 1 | manifold_pressure_minus_outside | [7FD0] timing_int_bound_3 | handed over as it is | `0x040AF6` |
| `0x0ADDF4` | 1 | worked out or not measured | - | - | `0x0415B8` |
| `0x0ADE94` | -20.04 | tipin_pull_value | [8060] tipin_pull_gain | handed over as it is | `0x042506` |
| `0x0ADEBC` | -20.04 | plate_airflow_step | [8060] tipin_pull_gain | handed over as it is | `0x042506` |
| `0x0ADEE4` | -20.04 | plate_airflow_step | [8060] tipin_pull_gain | handed over as it is | `0x042506` |
| `0x0AE034` | 6.554e+04 | coolant_at_start | [7FD8] timing_int_delay_a | - | `0x0410D4` |
| `0x0AE040` | 0.16 | worked out or not measured | - | - | `0x0410D4` |
| `0x0AE054` | 0.03999 | coolant_at_start | - | - | `0x0410D4` |
| `0x0AE068` | 0.03999 | coolant_at_start | - | - | `0x0410D4` |
| `0x0AE07C` | 0.022 | coolant_at_start | - | - | `0x0410D4` |
| `0x0AE090` | 0.022 | coolant_at_start | - | - | `0x0410D4` |
| `0x0AE0A4` | 6.375e+04 | coolant_at_start | [7FDA] cold_retard_state_1_passes | - | `0x0410D4` |
| `0x0AE0F8` | 0.05 | rpm | [81C0] knock_spread_gain_steady | handed over as it is | `0x043D68` |
| `0x0AE158` | -200 | rpm_lag_slow_change | [7F88] idle_speed_timing_low_band | handed over as it is | `0x040528` |
| `0x0AE4DC` | 1 | worked out or not measured | - | - | `0x0415B8` |

## Throttle and torque

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0AE7C4` | 1 | accel_pedal | [87AC] idle_air_demand_floor | factor | `0x04FE00` |
| `0x0AE8B4` | 0.9995 | accel_pedal | [87A8] idle_air_pedal_part | handed over as it is | `0x04FEF2` |
| `0x0AEAE4` | 0.1007 | coolant_temp | [8928] idle_target_ramp_ms_left | limit, or one part of several | `0x050E0C` |
| `0x0AEF54` | 0.4 | rpm | [8590] request_rise_step_1 | factor | `0x04F6E8` |
| `0x0AEF78` | 4 | rpm | [8594] request_rise_step_2 | factor | `0x04F6E8` |

## Idle speed and idle air

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0AE7EC` | 1 | worked out or not measured | [89CC] idle_air_fill_term | limit, or one part of several | `0x051E34` |
| `0x0AE828` | 100 | intake_air_temp | [8C5C] torque_cap_base_part | factor | `0x055A3C` |
| `0x0AE880` | 2048 | throttle_motor_supply_volts | [8D40] throttle_command_limited | - | `0x05783C` |
| `0x0AEC10` | 650 | coolant_at_start | [8950] idle_floor_cranking | handed over as it is | `0x051558` |
| `0x0AEC24` | 0.9766 | coolant_at_start | [8950] idle_floor_cranking | limit, or one part of several | `0x051558` |
| `0x0AEC38` | 1000 | coolant_temp | [895C] idle_speed_target_final | handed over as it is | `0x0517A0` |
| `0x0AEC88` | 1.1 | coolant_temp | [8A5C] idle_air_aircon | handed over as it is | `0x0531C4` |
| `0x0AEC9C` | 1.1 | coolant_temp | [8A5C] idle_air_aircon | handed over as it is | `0x0531C4` |
| `0x0AEDF4` | 0.99 | coolant_temp | [8AF0] idle_air_after_start_factor | handed over as it is | `0x053D78` |
| `0x0AEEA8` | 1000 | worked out or not measured | - | - | `0x0555A0` |
| `0x0AEEBC` | 50 | coolant_temp | [8C3C] idle_air_less_limit | handed over as it is | `0x055716` |
| `0x0AEF24` | 0.001 | worked out or not measured | [8BE8] idle_mean_share | handed over as it is | `0x0550EE` |
| `0x0AEFB4` | 1 | worked out or not measured | - | - | `0x052084` |
| `0x0AF3AC` | 0.9961 | battery_voltage | [8D98] rear_heater_battery_factor | handed over as it is | `0x057FCC` |
| `0x0AF408` | 29.7 | coolant_at_start | [8D90] rear_heater_duty_third_time | handed over as it is | `0x057FCC` |
| `0x0AF41C` | 29.7 | rpm x load_before_last_smoothing | [8D94] rear_heater_duty_normal | handed over as it is | `0x057FCC` |

## Boost, cams, fans and pumps

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0AF51C` | 30 | rpm | [8E6C] air_pump_airflow_limit | handed over as it is | `0x05A066` |
| `0x0AF56C` | 650 | coolant_temp | [9066] passes_over_650_rpm_a | - | `0x05FE7C` |
| `0x0AF580` | 6 | coolant_temp | - | - | `0x05FE7C` |
| `0x0AF58C` | 650 | coolant_temp | [905B] starter_engine_running | - | `0x05FE7C` |
| `0x0AF5A0` | 6 | coolant_temp | [905B] starter_engine_running | - | `0x05FE7C` |
| `0x0AF5B8` | 1000 | battery_voltage | [906A] passes_over_1000_rpm_starter | - | `0x05FE7C` |
| `0x0AF5F4` | 39.84 | airflow_for_cruise_maps | [9094] tgv_motor_duty | handed over as it is | `0x060AC4` |
| `0x0AF6A8` | -40 | speed_for_cruise_maps | [90FC] cruise_maps_intake_air_limit | handed over as it is | `0x060ECC` |
| `0x0AF6EC` | 1 | worked out or not measured | - | - | `0x0623FE` |
| `0x0AF700` | 1 | worked out or not measured | - | - | `0x0623FE` |
| `0x0AF714` | 1 | worked out or not measured | - | - | `0x0623FE` |
| `0x0AF728` | 1 | worked out or not measured | [9220] cam_second_factor_0 | handed over as it is | `0x06280C` |
| `0x0AF73C` | 1 | worked out or not measured | [9228] cam_second_factor_1 | handed over as it is | `0x062874` |
| `0x0AF764` | 1 | coolant_for_cam_control | [9260] cam_target_coolant_factor | handed over as it is | `0x062C42` |
| `0x0AF778` | 1 | coolant_for_cam_control | [92AC] cam_1_quick_duty | factor | `0x063150` |
| `0x0AF7B4` | 1250 | coolant_at_start | - | - | `0x0623FE` |
| `0x0AF7E0` | 1 | rpm | [92AC] cam_1_quick_duty | factor | `0x063150` |

## Sensors, boost duty, cruise and network

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0AA7B0` | 5.499 | front_o2_dry_grams | [5C58] front_heater_duty_wet | handed over as it is | `0x0129E6` |
| `0x0AAAF0` | -0.001221 | cruise_speed | [60F8] cruise_error_band_low | handed over as it is | `0x01962C` |
| `0x0AAB04` | 0.001221 | cruise_speed | [60FC] cruise_error_band_high | handed over as it is | `0x01962C` |
| `0x0AAB40` | 50 | rpm | - | - | `0x01912E` |
| `0x0AAB54` | 320 | cruise_speed | - | - | `0x01991A` |
| `0x0AABA4` | 1 | manifold_pressure | [60EC] cruise_sum_pressure_factor | handed over as it is | `0x01991A` |
| `0x0AABB8` | 1 | atm_pressure_current | [60B4] cruise_outside_pressure_factor | handed over as it is | `0x019D28` |
| `0x0AABCC` | 0.3216 | cruise_speed | - | - | `0x01A50C` |
| `0x0AAC1C` | 100 | cruise_speed | - | - | `0x01AF24` |
| `0x0AAC34` | 0.3 | cruise_speed | [6174] resume_held_step | handed over as it is | `0x01AF24` |
| `0x0AAC40` | 0.3 | cruise_speed | [6178] set_speed_up_step | handed over as it is | `0x01AF24` |
| `0x0AACAC` | 100 | vehicle_speed_kmh | [5DD5] msg601_request_pedal | - | `0x0161EC` |
| `0x0AACB8` | 100 | vehicle_speed_kmh | [5DD5] msg601_request_pedal | - | `0x0161EC` |
| `0x0AACC4` | 100 | vehicle_speed_kmh | [5DD5] msg601_request_pedal | - | `0x0161EC` |
| `0x0AADE0` | 13 | coolant_temp | [65E8] starter_hold_passes_left | - | `0x022D2C` |
| `0x0AADEC` | 3817 | coolant_at_start | [63A8] rear_o2_active_8D80_floor | handed over as it is | `0x01FC90` |
| `0x0AAE28` | 1 | intake_air_temp | [63EC] load_limit_in_use | factor | `0x01FE46` |
| `0x0AAE3C` | 1 | atm_pressure_current | [63EC] load_limit_in_use | factor | `0x01FE46` |
| `0x0AAE78` | 32 | rpm | [6404] ffb_641C_threshold | handed over as it is | `0x01FE46` |
| `0x0AAEA0` | 1000 | coolant_at_start | [6804] start_stumble_sum_wanted | - | `0x023BA4` |
| `0x0AB154` | 1 | intake_air_temp | [6A34] vapour_share_intake_factor | handed over as it is | `0x026FA8` |
| `0x0AB168` | 1 | rpm | [6A10] vapour_share_highest_used | - | `0x027032` |
| `0x0AB17C` | 1 | plate_opening_above_idle_plate | [6A10] vapour_share_highest_used | - | `0x027032` |
| `0x0AB190` | 1 | load_cell_delta | [69F8] airflow_for_vapour | limit, or one part of several | `0x026FFC` |
| `0x0AB1A4` | 20 | rpm | [6A4D] purge_vacuum_enough | - | `0x026842` |
| `0x0AB1CC` | 0.0009766 | worked out or not measured | - | - | `0x027132` |
| `0x0AB1E0` | 0.001938 | worked out or not measured | - | - | `0x027132` |
| `0x0AB1F4` | 0.0009766 | fn_03CD4A_out | [69FC] vapour_flow_share | - | `0x027132` |
| `0x0AB208` | 0.0004883 | fn_03CD4A_out | [69FC] vapour_flow_share | limit, or one part of several | `0x027132` |
| `0x0AB258` | 0.07001 | atm_pressure_current | [6A10] vapour_share_highest_used | handed over as it is | `0x027032` |
| `0x0AB430` | 1 | cruise_speed_last | - | - | `0x02B334` |
| `0x0AB444` | 1 | atm_pressure_current | [6BCC] p050e_least_heat | factor | `0x02B7C0` |
| `0x0AB660` | 6.001 | coolant_temp | - | - | `0x02B334` |
| `0x0AB69C` | 6.001 | coolant_temp | [6BDC] timing_under_reference_time | - | `0x02BB10` |
| `0x0AD44C` | 1 | worked out or not measured | - | - | `0x014A18` |

## Self-tests

| Table | Value | Input | Cell it moves | How | Reader |
|---|---|---|---|---|---|
| `0x0AB128` | 1 | worked out or not measured | - | - | `0x0BB9EA` |
| `0x0AB2B0` | 0.5 | misfire_rpm | [9A60] misfire_b_neighbour_share_next | handed over as it is | `0x077FA0` |
| `0x0AB2C4` | 0.5 | misfire_rpm | [9A64] misfire_b_neighbour_share_far | handed over as it is | `0x077FA0` |
| `0x0AB408` | 200 | misfire_rpm | [A1A8] misfire_pressure_change_limit_early | handed over as it is | `0x07737E` |
| `0x0AB458` | 1 | ram_tests_value | [9770] p2119_too_open_limit | - | `0x0BBCF8` |
| `0x0AB594` | 0.01001 | worked out or not measured | - | - | `0x06A61C` |
| `0x0AB5A8` | 1 | o2mon_sharpness | [93E0] catalyst_front_sensor_factor | handed over as it is | `0x06A61C` |
| `0x0AB5BC` | 2344 | [6010] | - | - | `0x0808C2` |
| `0x0AB5C8` | 2344 | [6010] | - | - | `0x0808C2` |
| `0x0AB5FC` | 11.1 | worked out or not measured | - | - | `0x08EA56` |
| `0x0AB610` | 11.1 | p0128_outside_temp | - | - | `0x08EC3C` |
| `0x0AB624` | 70 | p0128_outside_temp | [A8D4] p0128_second_good | - | `0x08EC3C` |
| `0x0AB638` | 9.995 | worked out or not measured | - | - | `0x08B5AA` |
| `0x0AB64C` | 90 | coolant_at_start | [A708] air_service_shut_limit | handed over as it is | `0x08B8BE` |
| `0x0AB700` | 1 | misfire_tables_set_neutral_value | [87BC] self_test_result_idle_plate_1 | - | `0x0BD7C0` |
| `0x0AB73C` | 200 | rec8_rpm_map_speed_mode_filtered | [870C] request_intelligent_low | handed over as it is | `0x0BD514` |
| `0x0AB748` | 400 | rec8_rpm_map_speed_mode_filtered | [8710] request_intelligent_high | handed over as it is | `0x0BD514` |
| `0x0AB760` | 57 | coldest_temp_since_start_cell | - | - | `0x08FEB6` |
| `0x0AB76C` | 15 | intake_air_temp | - | - | `0x08FF28` |
| `0x0AB778` | 175 | misfire_rpm | [A1A0] misfire_pressure_change_limit_gear | handed over as it is | `0x07737E` |
| `0x0AB784` | 100 | misfire_rpm | [A1A0] misfire_pressure_change_limit_gear | handed over as it is | `0x07737E` |
| `0x0AB928` | 0.3 | misfire_rpm | [9A64] misfire_b_neighbour_share_far | handed over as it is | `0x077FA0` |
| `0x0AB934` | 4000 | misfire_rpm | [9A34] misfire_rough_level | handed over as it is | `0x078142` |
| `0x0AB94C` | 4000 | misfire_rpm | [9A34] misfire_rough_level | handed over as it is | `0x078142` |
| `0x0AB97C` | 5 | rpm | [A20A] misfire_load_over_line_1 | - | `0x074A82` |
| `0x0AB988` | 10 | coolant_temp | [9A88] misfire_mon_pos_threshold | factor | `0x077FA0` |
| `0x0AB9AC` | 10 | coolant_temp | [9A80] misfire_mon_neg_threshold | factor | `0x077FA0` |
| `0x0AB9B8` | 10 | worked out or not measured | - | - | `0x077BC4` |
| `0x0AB9D0` | 100 | misfire_rpm | [A1A4] misfire_pressure_change_limit_later | handed over as it is | `0x07737E` |
| `0x0AB9DC` | 1.25 | ol_enrichment | [A1BC] misfire_too_lean_lambda | handed over as it is | `0x07A724` |
| `0x0ABA30` | 45 | p0128_outside_temp | [A8A8] modelled_coolant_raw | limit, or one part of several | `0x08E774` |
| `0x0ABA78` | 11.1 | worked out or not measured | - | - | `0x08EA56` |
| `0x0ABA84` | 1732 | worked out or not measured | - | - | `0x08EA56` |
| `0x0ABA90` | 6.99e+07 | worked out or not measured | - | - | `0x08EA56` |
| `0x0ABA9C` | 75 | p0128_outside_temp | - | - | `0x08EC3C` |
| `0x0ABAA8` | 70 | p0128_outside_temp | - | - | `0x08EC3C` |
| `0x0ABAC0` | 3.12e+04 | coolant_at_start | - | - | `0x08EC3C` |
| `0x0ABAD8` | 3.12e+04 | coolant_at_start | - | - | `0x08EC3C` |
| `0x0ABB2C` | 1 | worked out or not measured | [A778] air_pulse_limit_pump_time | handed over as it is | `0x089AB6` |
| `0x0ABB44` | 1 | coolant_at_start | [A78C] air_swing_valve_1_limit_coolant | handed over as it is | `0x08A028` |
| `0x0ABB50` | 1 | worked out or not measured | [A790] air_swing_valve_1_limit_pump_time | handed over as it is | `0x08A028` |
| `0x0ABB5C` | 1 | air_line_pressure_pump_start | [A7A8] air_pulse_both_shut_limit_start_pressure | handed over as it is | `0x08A8AC` |
| `0x0ABB98` | 7.058 | worked out or not measured | - | - | `0x091AA4` |
| `0x0ABEB4` | 1 | rpm x engine_load | [9A44] misfire_limit_factor_cruise_held | handed over as it is | `0x077B8E` |
| `0x0AC278` | 125 | plate_measured_above_stop | [9772] p2119_too_closed_limit | - | `0x0BBCF8` |
| `0x0AF158` | 500 | rec8_rpm_map_speed_mode_filtered | [8558] request_after_rpm_cap | handed over as it is | `0x0BC57C` |
| `0x0AF16C` | 500 | rec8_rpm_map_speed_mode_filtered | [870C] request_intelligent_low | handed over as it is | `0x0BD514` |
| `0x0AF180` | 500 | rec8_rpm_map_speed_mode_filtered | [8710] request_intelligent_high | handed over as it is | `0x0BD514` |
| `0x0AF1C0` | 500 | worked out or not measured | [85C0] request_cap_gearbox | handed over as it is | `0x0BCBBA` |
| `0x0AF1D8` | 1 | vehicle_speed_kmh x accel_pedal | [8728] request_share_sport_raw | handed over as it is | `0x0BCEA4` |
| `0x0AF1F4` | 1 | vehicle_speed_kmh x accel_pedal | [8724] request_share_sport_sharp_raw | handed over as it is | `0x0BCEA4` |
| `0x0AF210` | 1 | vehicle_speed_kmh x accel_pedal | [872C] request_share_intelligent_raw | handed over as it is | `0x0BCEA4` |
| `0x0AF280` | 500 | iam x rec8_rpm_map_speed_mode_filtered | [8570] request_after_knock_cap | - | `0x0BCAA0` |
