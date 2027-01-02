#!/usr/bin/env python3
"""Item 886 (plan row 686): lookup tables that hold one value, not 0, in every cell.  Running it checks each one and writes docs/flat-tables.md.
   F1 one value in every cell, not 0, in stock, 20.19c and 20.19e; F2 a changed value moves the cell the label names; F3 how: with the looked-up
   value doubled the cell holds that value (handed over), doubles as well (factor), or only changes at times (limit or part of a sum)."""
import json, os, re, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import table_probe as TP
import desc_types as D
ROWS = """
0ABEE4 873 032204 63C4,6624 - desc_ptr_table_state_block_update_by_airflow_and_rpm_flat
0AC2E8 873 02F494 - 72D4 desc_injection_angle_count_2_by_worked_out_value_flat
0AC2F4 873 02F494 - 72D5 desc_injection_angle_count_3_by_worked_out_value_flat
0AC300 873 02F494 - 72D7 desc_start_injection_crank_step_2_by_worked_out_value_flat
0AC3B8 873 0304BE 6350 7354,7358 desc_post_start_addend_a_by_coolant_flat_1
0AC3CC 873 0304BE 6350 7354,7364 desc_post_start_addend_a_by_coolant_flat_2
0AC408 873 030F02 7414 73F4,7428 desc_transient_t2_by_rpm_for_transient_flat
0AC41C 873 030F02 6350 73E8,73F4 desc_transient_airpressure_factor_by_coolant_flat
0AC43C 873 03110C 6354 7434,7400 desc_transient_mult_airpressure_by_start_coolant_flat
0AC470 873 031DB4 6350 76F4 desc_afc_model_time_constant_by_coolant_flat
0AC524 873 034C18 7874 787E desc_afc_lag_window_countdown_by_pulse_rule_copy_flat
0AC530 873 035218 7920 7924,78B8 desc_rear_o2_target_raw_by_rear_trim_airflow_flat
0AC804 873 02EF56 6350 72A8,72C8 desc_crank_end_rpm_by_coolant_flat
0AC8C4 873 02F57E 6350 - desc_short_restart_flags_by_coolant_flat
0ACBA4 873 030C38 6624 73B4,73C4 desc_transient_fuel_total_by_rpm_flat
0ACBF4 873 030C38 6624 73C8,73B4 desc_transient_t2_rpm_by_rpm_flat
0ACC1C 873 030C38 6350 73C0 desc_transient_t3_coolant_by_coolant_flat_1
0ACC30 873 030C38 6350 73C0 desc_transient_t3_coolant_by_coolant_flat_2
0ACC44 873 030C38 6350 73C0 desc_transient_t3_coolant_by_coolant_flat_3
0ACC58 873 030C38 6350 73C0 desc_transient_t3_coolant_by_coolant_flat_4
0ACC6C 873 030C38 6624 73CC desc_transient_t3_rpm_by_rpm_flat_1
0ACC80 873 030C38 6624 73CC desc_transient_t3_rpm_by_rpm_flat_2
0ACCE4 873 030F02 73B0 73F4,742C desc_transient_t2_by_wall_model_load_input_flat_1
0ACCF8 873 030F02 73B0 73F4,7430 desc_transient_t2_by_wall_model_load_input_flat_2
0ACD0C 873 030F02 73B0 73F8 desc_transient_t3_by_wall_model_load_input_flat_1
0ACD20 873 030F02 73B0 73F8 desc_transient_t3_by_wall_model_load_input_flat_2
0ACD54 873 03110C 6354 7438,73E0 desc_transient_mult_step_a_by_start_coolant_flat
0ACD68 873 03110C 6354 743C,73E4 desc_transient_mult_step_b_by_start_coolant_flat
0ACDCC 873 030C38 6350 7446 desc_transient_after_start_latch_by_coolant_flat_1
0ACDE0 873 030C38 6350 7446 desc_transient_after_start_latch_by_coolant_flat_2
0ACE40 873 0331C6 6350 772C,7730 desc_afc_bound_cap_table_by_coolant_flat
0ACE54 873 033AD4 - - desc_post_lean_passes_count_table_flat
0ACF14 873 035340 63CC 78C0 desc_rear_o2_step_direction_by_airflow_half_lag_32ms_flat_1
0ACF28 873 035340 63CC 78C0 desc_rear_o2_step_direction_by_airflow_half_lag_32ms_flat_2
0ACFB4 873 0353BC 7920 78D4,78DC desc_ctl7904_gain_and_window_select_by_rear_trim_airflow_flat
0AD004 873 0355B8 63CC 78F0 desc_rear_trim_controller_by_airflow_half_lag_32ms_flat_1
0AD018 873 0355B8 63CC 78F4,78E8 desc_rear_trim_controller_by_airflow_half_lag_32ms_flat_2
0AD02C 873 0355B8 63CC 78F0 desc_rear_trim_controller_by_airflow_half_lag_32ms_flat_3
0AD040 873 0355B8 63CC 78F4,78E8 desc_rear_trim_controller_by_airflow_half_lag_32ms_flat_4
0AD068 873 0359A4 7970 7974 desc_rear_learn_step_up_by_rear_learn_maf_flat
0AD07C 873 0359A4 7970 7978,7944 desc_rear_learn_step_down_by_rear_learn_maf_flat
0AD458 873 03161E 6624 745E desc_cl_hysteresis_b_by_rpm_flat
0AD4EC 873 02F2D8 63F8,6624 7278 desc_injection_angle_by_valves_180_by_load_and_rpm_flat_1
0AD508 873 02F2D8 63F8,6624 7278 desc_injection_angle_by_valves_180_by_load_and_rpm_flat_2
0AD5B0 873 0304BE 6624,895C 7360,7354 desc_post_start_a_factor_2_by_rpm_and_coolant_flat
0ADA5C 873 0359A4 796C,7964 797C desc_rear_learn_band_low_by_rear_learn_load_and_rear_learn_rpm_flat
0ADA70 873 0359A4 796C,7964 7980,794E desc_rear_learn_band_high_by_rear_learn_load_and_rear_learn_rpm_flat
0AC6FC 874 038C50 6624 7B4C,7B50 desc_idle_balance_fuel_2_by_rpm_flat
0AC774 874 039F42 6350 7BF4,7BE4 desc_addend_factor_1_by_coolant_flat
0AD0C4 874 036322 63C4 79EA desc_ol_delay_word_b_by_airflow_flat
0AD0D0 874 036322 63C4 79EC desc_ol_delay_word_c_by_airflow_flat
0AD104 874 03726A 63FC 7A48,7A70 desc_vapour_fuel_share_lagged_by_load_cell_delta_flat
0AD118 874 038E64 6350 7B8C,7B90 desc_blk7B7C_sum_S_by_coolant_flat_1
0AD12C 874 038E64 6350 7B8C,7B90 desc_blk7B7C_sum_S_by_coolant_flat_2
0AD140 874 038E64 6350 7B8C,7B94 desc_blk7B7C_sum_S_by_coolant_flat_3
0AD190 874 038E64 63F8 7B8C,7B94 desc_blk7B7C_sum_S_by_load_flat
0AD1E0 874 038E64 6350 7B8C,7B94 desc_blk7B7C_sum_S_by_coolant_flat_5
0AD208 874 038E64 6624 7B7C desc_blk7B7C_state_A_by_rpm_flat
0AD21C 874 038E64 6624 7B84 desc_blk7B7C_state_B_by_rpm_flat_2
0AD258 874 03952C 6354 7BC0 desc_rich_target_coolant_factor_by_start_coolant_flat
0AD280 874 039B1E 6364 7BD4,7BE1 desc_speed_change_limit_by_air_by_intake_air_temp_flat_1
0AD294 874 039B1E 6364 7BD4 desc_speed_change_limit_by_air_by_intake_air_temp_flat_2
0AD2A8 874 039B1E 6364 7BD4,7BE1 desc_speed_change_limit_by_air_by_intake_air_temp_flat_3
0AD2BC 874 039B1E 6364 7BD4 desc_speed_change_limit_by_air_by_intake_air_temp_flat_4
0AD2D0 874 039B1E 6364 7BD4 desc_speed_change_limit_by_air_by_intake_air_temp_flat_5
0AD2E4 874 039B1E 6364 7BD4,7BE1 desc_speed_change_limit_by_air_by_intake_air_temp_flat_6
0AD2F8 874 039B1E 6364 7BD4,7BE1 desc_speed_change_limit_by_air_by_intake_air_temp_flat_7
0AD30C 874 039B1E 6364 7BD4 desc_speed_change_limit_by_air_by_intake_air_temp_flat_8
0AD320 874 039B1E 6364 7BD4,7BE1 desc_speed_change_limit_by_air_by_intake_air_temp_flat_9
0AD334 874 039B1E 6364 7BD4 desc_speed_change_limit_by_air_by_intake_air_temp_flat_10
0AD3C4 874 03A5E4 6354 7C34,7C38 desc_tip_in_enrichment_compensation_d_ect
0ADA40 874 03A32E 63F8,6624 7C08 desc_misfire_flag_rpm_by_load_and_rpm_flat
0ADA84 874 03F00C 6624 7EF4,7EE4 desc_timing_floor_step_a_by_rpm_flat
0ADA98 874 03F00C 6350 7EF8,7EE4 desc_timing_floor_step_b_by_coolant_flat
0ADB24 874 03FCA2 6898 7F50,7F14 desc_coast_timing_rpm_table_by_outside_pressure_flat
0AE2E4 874 03FCA2 63F8,6624 7F54,7F18 desc_coast_timing_map_by_load_and_rpm_flat
0ADC28 875 040528 7FBC 7FA0 desc_idle_timing_weight_by_cold_start_retard_flat
0ADC3C 875 040AF6 6624 7FB0,7FB4 desc_cold_retard_cruise_factor_lag_by_rpm_flat_1
0ADC50 875 040AF6 - 7FB0,7FB4 desc_cold_retard_cruise_factor_lag_by_worked_out_value_flat_1
0ADC64 875 040AF6 6624 7FB0,7FB4 desc_cold_retard_cruise_factor_lag_by_rpm_flat_2
0ADC78 875 040AF6 6624 7FB0,7FB4 desc_cold_retard_cruise_factor_lag_by_rpm_flat_3
0ADC8C 875 040AF6 6624 7FB0,7FB4 desc_cold_retard_cruise_factor_lag_by_rpm_flat_4
0ADCF0 875 040AF6 - - desc_timing_integrator_bound_factors_table_flat_1
0ADD04 875 040AF6 - 7FB0,7FB4 desc_cold_retard_cruise_factor_lag_by_worked_out_value_flat_2
0ADD18 875 040AF6 - - desc_timing_integrator_bound_factors_table_flat_2
0ADD2C 875 040AF6 6624 7FB0,7FB4 desc_cold_retard_cruise_factor_lag_by_rpm_flat_9
0ADDB8 875 040AF6 6898 7FC4 desc_timing_int_bound_1_by_outside_pressure_flat
0ADDCC 875 040AF6 6210 7FD0 desc_timing_int_bound_3_by_manifold_pressure_minus_flat
0ADDF4 875 0415B8 - - desc_ol_timing_retard_ramp_table_flat_1
0ADE94 875 042506 8070 8060 desc_tipin_pull_gain_by_tipin_pull_value_flat_1
0ADEBC 875 042506 62F4 8060 desc_tipin_pull_gain_by_plate_airflow_flat_3
0ADEE4 875 042506 62F4 8060 desc_tipin_pull_gain_by_plate_airflow_flat_4
0AE034 875 0410D4 6354 7FD8 desc_timing_int_delay_a_by_start_coolant_flat
0AE040 875 0410D4 - - desc_cold_start_retard_table_flat
0AE054 875 0410D4 6354 - desc_cold_start_retard_by_start_coolant_flat_1
0AE068 875 0410D4 6354 - desc_cold_start_retard_by_start_coolant_flat_2
0AE07C 875 0410D4 6354 - desc_cold_start_retard_by_start_coolant_flat_3
0AE090 875 0410D4 6354 - desc_cold_start_retard_by_start_coolant_flat_4
0AE0A4 875 0410D4 6354 7FDA desc_cold_retard_state_1_passes_by_start_coolant_flat
0AE0F8 875 043D68 6624 81C0,8100 desc_knock_spread_gain_steady_by_rpm_flat
0AE158 875 040528 663C 7F88,7FA6 desc_idle_speed_timing_low_band_by_rpm_lag_slow_change_flat
0AE4DC 875 0415B8 - - desc_ol_timing_retard_ramp_table_flat_4
0AE7C4 876 04FE00 64D8 87AC,87A0 desc_idle_air_demand_floor_by_pedal_flat
0AE8B4 876 04FEF2 64D8 87A8 desc_idle_air_pedal_part_by_pedal_flat
0AEAE4 876 050E0C 6350 8928,8978 desc_idle_target_ramp_ms_left_by_coolant_flat
0AEF54 876 04F6E8 6624 8590,86C8 desc_request_rise_step_1_by_rpm_flat
0AEF78 876 04F6E8 6624 8594,86CC desc_request_rise_step_2_by_rpm_flat
0AE7EC 877 051E34 - 89CC,89D0 desc_idle_air_fill_term_by_worked_out_value_flat
0AE828 877 055A3C 6364 8C5C,8C68 desc_torque_cap_base_part_by_intake_air_temp_flat
0AE880 877 05783C 6598 8D40,8D55 desc_throttle_command_limited_by_throttle_motor_supply_flat
0AEC10 877 051558 6354 8950 desc_idle_floor_cranking_by_start_coolant_flat_1
0AEC24 877 051558 6354 8950 desc_idle_floor_cranking_by_start_coolant_flat_2
0AEC38 877 0517A0 6350 895C,8964 desc_idle_speed_target_final_by_coolant_flat
0AEC88 877 0531C4 6350 8A5C desc_idle_air_aircon_by_coolant_flat_1
0AEC9C 877 0531C4 6350 8A5C desc_idle_air_aircon_by_coolant_flat_2
0AEDF4 877 053D78 6350 8AF0,8AEC desc_idle_air_after_start_factor_by_coolant_flat
0AEEA8 877 0555A0 - - desc_idle_air_subtract_conditions_table_flat
0AEEBC 877 055716 6350 8C3C desc_idle_air_less_limit_by_coolant_flat
0AEF24 877 0550EE - 8BE8 desc_idle_mean_share_by_worked_out_value_flat
0AEFB4 877 052084 - - desc_idle_feedback_term_limiter_by_worked_out_value_flat
0AF3AC 877 057FCC 4130 8D98,4400 desc_rear_heater_battery_factor_by_battery_flat
0AF408 877 057FCC 6354 8D90 desc_rear_heater_duty_third_time_by_start_coolant_flat
0AF41C 877 057FCC 6624,63E8 8D94,4400 desc_rear_heater_duty_normal_by_rpm_and_load_before_last_smoothing_flat
0AF51C 878 05A066 6624 8E6C,8E79 desc_air_pump_airflow_limit_by_rpm_flat
0AF56C 878 05FE7C 6350 9066 desc_passes_over_650_rpm_a_by_coolant_flat
0AF580 878 05FE7C 6350 - desc_starter_engine_runs_by_coolant_flat
0AF58C 878 05FE7C 6350 905B,9068 desc_starter_engine_running_by_coolant_flat_1
0AF5A0 878 05FE7C 6350 905B desc_starter_engine_running_by_coolant_flat_2
0AF5B8 878 05FE7C 4130 906A,905B desc_passes_over_rpm_starter_by_battery_flat
0AF5F4 878 060AC4 90F0 9094 desc_tgv_motor_duty_by_airflow_for_cruise_maps_flat
0AF6A8 878 060ECC 90EC 90FC,9118 desc_cruise_maps_intake_air_limit_by_speed_for_cruise_maps_flat
0AF6EC 878 0623FE - - desc_cam_feedback_terms_table_flat_1
0AF700 878 0623FE - - desc_cam_feedback_terms_table_flat_2
0AF714 878 0623FE - - desc_cam_feedback_terms_table_flat_3
0AF728 878 06280C - 9220 desc_cam_second_factor_0_by_worked_out_value_flat
0AF73C 878 062874 - 9228 desc_cam_second_factor_1_by_worked_out_value_flat
0AF764 878 062C42 912C 9260,9230 desc_cam_target_coolant_factor_by_coolant_for_cam_control_flat
0AF778 878 063150 912C 92AC,92D4 desc_cam_1_quick_duty_by_coolant_for_cam_control_flat
0AF7B4 878 0623FE 6354 - desc_cam_feedback_terms_by_start_coolant_flat
0AF7E0 878 063150 6624 92AC,92D0 desc_cam_1_quick_duty_by_rpm_flat
0AA7B0 879 0129E6 5C3C 5C58,5C10 desc_front_heater_duty_wet_by_front_o2_dry_grams_flat
0AAAF0 879 01962C 5FFC 60F8 desc_cruise_error_band_low_by_cruise_speed_flat
0AAB04 879 01962C 5FFC 60FC desc_cruise_error_band_high_by_cruise_speed_flat
0AAB40 879 01912E 6624 - desc_cruise_flags_and_16pass_scheduler_by_rpm_flat
0AAB54 879 01991A 5FFC - desc_cruise_gain_and_integrator_by_cruise_speed_flat
0AABA4 879 01991A 620C 60EC desc_cruise_sum_pressure_factor_by_manifold_pressure_flat
0AABB8 879 019D28 6898 60B4 desc_cruise_outside_pressure_factor_by_outside_pressure_flat
0AABCC 879 01A50C 5FFC - desc_cruise_speed_rise_by_cruise_speed_flat
0AAC1C 879 01AF24 5FFC - desc_cruise_set_speeds_by_cruise_speed_flat
0AAC34 879 01AF24 5FFC 6174,20C4 desc_resume_held_by_cruise_speed_flat
0AAC40 879 01AF24 5FFC 6178 desc_set_speed_up_by_cruise_speed_flat
0AACAC 879 0161EC 65FC 5DD5 desc_msg601_request_pedal_by_speed_flat_1
0AACB8 879 0161EC 65FC 5DD5 desc_msg601_request_pedal_by_speed_flat_2
0AACC4 879 0161EC 65FC 5DD5 desc_msg601_request_pedal_by_speed_flat_3
0AADE0 879 022D2C 6350 65E8,65E9 desc_starter_hold_passes_left_by_coolant_flat
0AADEC 879 01FC90 6354 63A8,63A4 desc_rear_o2_active_floor_by_start_coolant_flat
0AAE28 879 01FE46 6364 63EC,642C desc_load_limit_in_use_by_intake_air_temp_flat
0AAE3C 879 01FE46 6898 63EC,6430 desc_load_limit_in_use_by_outside_pressure_flat
0AAE78 879 01FE46 6624 6404 desc_ffb_threshold_by_rpm_flat
0AAEA0 879 023BA4 6354 6804 desc_start_stumble_sum_wanted_by_start_coolant_flat
0AB154 879 026FA8 6364 6A34,6A00 desc_vapour_share_intake_factor_by_intake_air_temp_flat
0AB168 879 027032 6624 6A10,6A08 desc_vapour_share_highest_used_by_rpm_flat
0AB17C 879 027032 62F8 6A10,6A08 desc_vapour_share_highest_used_by_throttle_flat
0AB190 879 026FFC 63FC 69F8,6A38 desc_airflow_for_vapour_by_load_cell_delta_flat
0AB1A4 879 026842 6624 6A4D desc_purge_vacuum_enough_by_rpm_flat
0AB1CC 879 027132 - - desc_vapour_share_by_worked_out_value_flat
0AB1E0 879 027132 - - desc_vapour_share_table_flat
0AB1F4 879 027132 7D68 69FC desc_vapour_flow_share_by_fn_out_flat_1
0AB208 879 027132 7D68 69FC desc_vapour_flow_share_by_fn_out_flat_2
0AB258 879 027032 6898 6A10,6A2C desc_vapour_share_highest_used_by_outside_pressure_flat_3
0AB430 879 02B334 6000 - desc_cold_start_monitor_enables_by_cruise_speed_last_flat
0AB444 879 02B7C0 6898 6BCC desc_p050e_least_heat_by_outside_pressure_flat
0AB660 879 02B334 6350 - desc_cold_start_monitor_enables_by_coolant_flat
0AB69C 879 02BB10 6350 6BDC,6BE0 desc_timing_under_reference_time_by_coolant_flat
0AD44C 879 014A18 - - desc_can_tx_0x600_pack_table_flat
0AB128 880 0BB9EA - - desc_pedal_speed_limit_factor_table_flat
0AB2B0 880 077FA0 A198 9A60 desc_misfire_b_neighbour_share_next_by_misfire_rpm_flat
0AB2C4 880 077FA0 A198 9A64 desc_misfire_b_neighbour_share_far_by_misfire_rpm_flat_1
0AB408 880 07737E A198 A1A8,A1F2 desc_misfire_pressure_change_limit_by_misfire_rpm_flat_1
0AB458 880 0BBCF8 4000 9770,6AA4 desc_p2119_too_open_limit_by_worked_out_value_flat
0AB594 880 06A61C - - desc_front_o2_verdict_table_flat
0AB5A8 880 06A61C 9398 93E0 desc_catalyst_front_sensor_factor_by_o2mon_sharpness_flat
0AB5BC 880 0808C2 6010 - desc_p0137_verdict_by_worked_out_value_flat_1
0AB5C8 880 0808C2 6010 - desc_p0137_verdict_by_worked_out_value_flat_2
0AB5FC 880 08EA56 - - desc_p0128_verdict_early_table_flat_1
0AB610 880 08EC3C 30A0 - desc_p0128_verdict_warm_by_p0128_outside_temp_flat_1
0AB624 880 08EC3C 30A0 A8D4 desc_p0128_second_good_by_p0128_outside_temp_flat
0AB638 880 08B5AA - - desc_air_service_test_steps_table_flat
0AB64C 880 08B8BE 6354 A708,A810 desc_air_service_shut_limit_by_start_coolant_flat
0AB700 880 0BD7C0 2C00 87BC,87C0 desc_self_test_result_idle_plate_1_by_worked_out_value_flat
0AB73C 880 0BD514 679C 870C,866C desc_request_intelligent_low_by_map_rpm_flat_1
0AB748 880 0BD514 679C 8710,8670 desc_request_intelligent_high_by_map_rpm_flat_1
0AB760 880 08FEB6 682C - desc_p0116_allowed_by_coldest_temp_since_start_flat
0AB76C 880 08FF28 6364 - desc_p0116_judge_by_intake_air_temp_flat
0AB778 880 07737E A198 A1A0 desc_misfire_pressure_change_limit_by_misfire_rpm_flat_2
0AB784 880 07737E A198 A1A0,A161 desc_misfire_pressure_change_limit_by_misfire_rpm_flat_3
0AB928 880 077FA0 A198 9A64 desc_misfire_b_neighbour_share_far_by_misfire_rpm_flat_2
0AB934 880 078142 A198 9A34 desc_misfire_rough_level_by_misfire_rpm_flat_1
0AB94C 880 078142 A198 9A34 desc_misfire_rough_level_by_misfire_rpm_flat_2
0AB97C 880 074A82 6624 A20A,A20B desc_misfire_load_over_line_1_by_rpm_flat
0AB988 880 077FA0 6350 9A88 desc_misfire_mon_pos_threshold_by_coolant_flat
0AB9AC 880 077FA0 6350 9A80 desc_misfire_mon_neg_threshold_by_coolant_flat
0AB9B8 880 077BC4 - - desc_misfire_mon_thresholds_load_table_flat
0AB9D0 880 07737E A198 A1A4,A161 desc_misfire_pressure_change_limit_by_misfire_rpm_flat_4
0AB9DC 880 07A724 798C A1BC,A1F5 desc_misfire_too_lean_lambda_by_ol_enrichment_flat
0ABA30 880 08E774 30A0 A8A8 desc_modelled_coolant_raw_by_p0128_outside_temp_flat
0ABA78 880 08EA56 - - desc_p0128_verdict_early_table_flat_2
0ABA84 880 08EA56 - - desc_p0128_verdict_early_table_flat_3
0ABA90 880 08EA56 - - desc_p0128_verdict_early_table_flat_4
0ABA9C 880 08EC3C 30A0 - desc_p0128_verdict_warm_by_p0128_outside_temp_flat_2
0ABAA8 880 08EC3C 30A0 - desc_p0128_verdict_warm_by_p0128_outside_temp_flat_3
0ABAC0 880 08EC3C 6354 - desc_p0128_verdict_warm_by_start_coolant_flat_1
0ABAD8 880 08EC3C 6354 - desc_p0128_verdict_warm_by_start_coolant_flat_2
0ABB2C 880 089AB6 - A778 desc_air_pulse_limit_pump_time_by_worked_out_value_flat
0ABB44 880 08A028 6354 A78C desc_air_swing_valve_1_limit_by_start_coolant_flat
0ABB50 880 08A028 - A790 desc_air_swing_valve_1_limit_pump_by_worked_out_value_flat
0ABB5C 880 08A8AC A5F4 A7A8 desc_air_pulse_both_shut_limit_by_air_line_pressure_pump_flat
0ABB98 880 091AA4 - - desc_leak_test_steps_by_worked_out_value_flat
0ABEB4 880 077B8E 6624,63F8 9A44 desc_misfire_limit_factor_cruise_by_rpm_and_load_flat
0AC278 880 0BBCF8 9758 9772 desc_p2119_too_closed_limit_by_plate_measured_above_stop_flat
0AF158 880 0BC57C 679C 8558,86AC desc_request_after_rpm_cap_by_map_rpm_flat
0AF16C 880 0BD514 679C 870C,85C4 desc_request_intelligent_low_by_map_rpm_flat_2
0AF180 880 0BD514 679C 8710,85C4 desc_request_intelligent_high_by_map_rpm_flat_2
0AF1C0 880 0BCBBA - 85C0,86B8 desc_request_cap_gearbox_by_worked_out_value_flat
0AF1D8 880 0BCEA4 65FC,64D8 8728,85C8 desc_request_share_sport_raw_by_speed_and_pedal_flat
0AF1F4 880 0BCEA4 65FC,64D8 8724,85A8 desc_request_share_sport_sharp_raw_by_speed_and_pedal_flat
0AF210 880 0BCEA4 65FC,64D8 872C,85CC desc_request_share_intelligent_raw_by_speed_and_pedal_flat
0AF280 880 0BCAA0 3234,679C 8570,86C0 desc_request_after_knock_cap_by_iam_and_map_rpm_flat
"""
X = [x.split() for x in ROWS.strip().splitlines()]
AREA = {'873': 'Fuel, closed loop and learning', '874': 'Open loop, idle fuel and the cuts', '875': 'Timing and knock', '876': 'Throttle and torque', '877': 'Idle speed and idle air', '878': 'Boost, cams, fans and pumps', '879': 'Sensors, boost duty, cruise and network', '880': 'Self-tests'}


def cells(rom, a):
    q = D.read_table(rom, a)['values']
    flat = []
    def go(v): [go(w) for w in v] if isinstance(v, (list, tuple)) else flat.append(v)
    go(q); return flat


def job(x):
    d, fn, c = int(x[0], 16), int(x[2], 16), [int(q, 16) for q in x[4].split(',') if q != '-']
    hit, moved, how = 0, set(), {}
    for seed in range(260):
        a = TP.run(fn, seed)
        h = [q for q in a['hits'] if q[0] == d]
        if not h or not a['end']: continue
        hit += 1; val = []
        b = TP.run(fn, seed, d, lambda v: (val.append(v), v * 2)[1])
        for k in c:
            p, q = a['out'].get(0xFFFF0000 | k), b['out'].get(0xFFFF0000 | k)
            if not p or not q or p == q: continue
            moved.add(k)
            if p[0] == 4 and val:
                u, w = TP.T.b2f(p[1]), TP.T.b2f(q[1]); v = float(val[0]); near = lambda m, n: abs(m - n) <= 1e-3 * max(abs(n), 1e-6)
                z = 'handed over' if near(u, v) and near(w, 2 * v) else 'factor' if near(w, 2 * u) else 'part'
                how.setdefault(k, {}).setdefault(z, 0); how[k][z] += 1
        for k in c: how.setdefault(k, {}).setdefault('same', 0)
        if hit >= 14: break
    w = how.get(c[0], {}) if c else {}; n = sum(v for k, v in w.items() if k != 'same')
    kind = 'not seen' if not n else max(('handed over', 'factor', 'part'), key=lambda k: w.get(k, 0)) if max(w.get(k, 0) for k in ('handed over', 'factor', 'part')) >= .7 * n else 'part'
    return x[0], hit, len(moved), kind


if __name__ == '__main__':
    L = {int(r['address'], 16): r for r in json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']}; nm = lambda c: L.get(0xFFFF0000 | int(c, 16), {}).get('name', '')
    rom = [open(os.path.join(R, 'rom', n), 'rb').read() for n in ('ae5l600l.bin', 'AE5L600L 20g rev 20.19c.bin', 'AE5L600L 20g rev 20.19e.bin')]
    v = {x[0]: [set(cells(r, int(x[0], 16))) for r in rom] for x in X}; bad = [k for k, s in v.items() if len(s[0]) != 1 or s[0] != s[1] or s[1] != s[2] or 0 in s[0]]
    print('FAIL ' if bad else 'PASS ', f'F1  {len(X)} tables, {len(bad)} not flat, 0, or unlike stock', bad[:6])
    with Pool(5) as p: G = {r[0]: r[1:] for r in p.imap_unordered(job, X, chunksize=2)}
    want = [x for x in X if x[4] != '-' and G[x[0]][0]]; no = [x[0] for x in want if not G[x[0]][1]]
    print('FAIL ' if len(no) > .1 * len(want) else 'PASS ', f'F2  {len(want) - len(no)} of {len(want)} tables reached moved their cell when the value was doubled', no[:8])
    k = {}
    for x in X: k.setdefault(G[x[0]][2], []).append(x[0])
    print('      F3', {a: len(b) for a, b in k.items()})
    ok = not bad and len(no) <= .1 * len(want)
    if ok:
        say = {'handed over': 'handed over as it is', 'factor': 'factor', 'part': 'limit, or one part of several', 'not seen': '-'}
        o = ['# Lookup tables with one value in every cell', '', f'{len(X)} tables without a definition in ECUFlash that hold one value, not 0, in every cell (corrections item 886). Made by `scripts/trace/emu_flat_tables.py`. Tables that are all 0: item 719.', '',
             'The input of such a table does not matter as shipped. Stock, 20.19c and 20.19e hold the same value. **Nothing here needs an edit, and none was tried on the car.** If one is ever filled: follow the moved cell first, it is the next step, not the end effect.', '',
             '"How" comes from doubling the value in the emulator: the cell holds the value itself, doubles with it (factor), or only changes at times. A factor of 1 does nothing now.', '']
        for i, t in AREA.items():
            q = [x for x in X if x[1] == i]
            if not q: continue
            o += [f'## {t}', '', '| Table | Value | Input | Cell it moves | How | Reader |', '|---|---|---|---|---|---|']
            o += [f'| `0x{x[0]}` | {next(iter(v[x[0]][1])):.4g} | {" x ".join(nm(c) or "[" + c + "]" for c in x[3].split(",")) if x[3] != "-" else "worked out or not measured"} | {"[" + x[4].split(",")[0] + "] " + nm(x[4].split(",")[0]) if x[4] != "-" else "-"} | {say[G[x[0]][2]]} | `0x{x[2]}` |' for x in q] + ['']
        open(os.path.join(R, 'docs/flat-tables.md'), 'w').write('\n'.join(o))
    print(f'\n{len(X)} tables.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
