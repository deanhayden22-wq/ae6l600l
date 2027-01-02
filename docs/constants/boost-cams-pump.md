# Numbers no definition names: Boost, cams, fuel pump, fans, air pump

350 single numbers read by the code at `0x047000`..`0x065FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow; "or ?" at the end: on another path something else is stored there.
* "[cell] = **it**" can be a store or the question "is it equal?"; both are written alike.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
"Pump" is the cold-start air pump. The anti-theft code in `0x04B000`..`0x04FFFF` is left out of this page on purpose.

**What stands out**

* **The tune changed none of these numbers.** 20.19c and 20.19e carry the stock value in every row.
* **Cams on or parked** (`0x0D9E78`..`0x0D9E94`): coolant from 0 to 5 °C up to 110 to 115 °C, engine speed from 200 to 300 rpm up to 8500 to 8600 rpm.
* **Cam control:** the direct correction is a short kick for a jump of the error past 5° (`0x0D9F44`..`0x0D9F50`) (over about 12.5° in one pass, item 1157); a cam that stays short gets nothing from it. Its gain is 1.25 for a positive jump and 1.5 for a negative one (`0x0D9F54`..`0x0D9F60`), before two correction tables. The learned holding duty stays between 24.4 % and 52.8 % (`0x0D9F38`, `0x0D9F3C`), 40 % at the start (`0x0D9F40`).
* **Cam zero angle** is learned between 0 and 50° (`0x0D9FEC`, `0x0D9FF0`), 30° after a memory loss (`0x0D9FFC`, `0x0DA000`).
* **Cam valve cleaning strokes** start at 95 % duty (`0x0D8B00`).
* **Fans at a calm cruise** (`0x0D9364`..`0x0D9394`): 40 to 105 km/h, under 3000 rpm, intake air under 40 °C.
* **Cold-start air pump:** needs 10.9 V to start and stops 2 V lower (`0x0D93C0`, `0x0D93C4`).
* **Cruise / non-cruise blend** moves 0.008 per pass, so 125 passes from one side to the other (`0x0D9B40`, `0x0D9B44`).
* **Torque request:** how fast it may rise in each gear is set by `0x0D63C4`..`0x0D642C`.
<!-- notes -->

| Address | Name | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|---|
| `0x0C0000` | rom_stamp_to_ram_value_1 | u8 | 65 | same | [BF90] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0001` | rom_stamp_to_ram_value_2 | u8 | 69 | same | [BF91] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0002` | rom_stamp_to_ram_value_3 | u8 | 53 | same | [BF92] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0003` | rom_stamp_to_ram_value_4 | u8 | 76 | same | [BF93] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0004` | rom_stamp_to_ram_value_5 | u8 | 54 | same | [BF94] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0005` | rom_stamp_to_ram_value_6 | u8 | 48 | same | [BF95] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0006` | rom_stamp_to_ram_value_7 | u8 | 48 | same | [BF96] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0007` | rom_stamp_to_ram_value_8 | u8 | 76 | same | [BF97] = **it** | `0x05CF7C` rom_stamp_to_ram |
| `0x0C0110` | knock_cal_copy_cam_2_pulses_expected_value | u8 | 2 | same | [8DCE] = **it**<br>[8DCF] = **it** | `0x058800` knock_cal_copy |
| `0x0C0111` | knock_cal_copy_cam_2_count_value | u8 | 3 | same | [8DCA] = **it**<br>[8DCB] = **it** | `0x058800` knock_cal_copy |
| `0x0C0112` | knock_cal_copy_cam_2_angle_step_1_value | u8 | 2 | same | [8DC4] = **it** | `0x058800` knock_cal_copy |
| `0x0C0113` | knock_cal_copy_cam_3_angle_step_1_value | u8 | 8 | same | [8DC6] = **it** | `0x058800` knock_cal_copy |
| `0x0C0114` | knock_cal_copy_cam_2_angle_step_2_value | u8 | 14 | same | [8DC5] = **it** | `0x058800` knock_cal_copy |
| `0x0C0115` | knock_cal_copy_cam_3_angle_step_2_value | u8 | 20 | same | [8DC7] = **it** | `0x058800` knock_cal_copy |
| `0x0C306A` | sai_pump_time_used_margin_high | u16 | 62 | same | 0x0BEA98() > (**it** + 15) | `0x059564` sai_pump_time_used |
| `0x0C306E` | sai_pump_time_used_margin_low | u16 | 15 | same | 0x0BEA98() > (62 + **it**) | `0x059564` sai_pump_time_used |
| `0x0C30B0` | pedal_released_pedal_released_pass_count_limit | u16 | 3 | same | [85D4] >= **it**<br>[85D4] = **it** | `0x04FBE0` pedal_released_check<br>`0x04F574` torque_request_block_init |
| `0x0C3444` | pedal_released_request_as_sport_pedal_limit_1 | f32 | 0.001 | same | **it** or 0.001 > [8584] | `0x04FBE0` pedal_released_check |
| `0x0C3448` | pedal_released_request_as_sport_pedal_limit_2 | f32 | 0.001 | same | 0.001 or **it** > [8584] | `0x04FBE0` pedal_released_check |
| `0x0C344C` | pedal_released_request_as_sport_pedal_limit_3 | f32 | 0.252 | same | **it** or 0.252 > [8584] | `0x04FBE0` pedal_released_check |
| `0x0C3450` | pedal_released_request_as_sport_pedal_limit_4 | f32 | 0.252 | same | 0.252 or **it** > [8584] | `0x04FBE0` pedal_released_check |
| `0x0C47BD` | wake_timer_first_setting_limit | u8 | 0 | same | **it** = 0 | `0x05B82E` wake_timer_first_setting |
| `0x0C47BF` | wake_timer_next_wait_limit | u8 | 5 | same | **it** >= 2<br>[3694] = **it**<br>[8EEE] = **it** or 7 or 9 | `0x05BB38` wake_timer_next_wait<br>`0x05BE18` wake_timer_ask_next<br>`0x05B73C` wake_count_update |
| `0x0C47C0` | wake_timer_ask_next_wake_timer_count_value | u8 | 7 | same | [3694] = **it**<br>[8EEE] = 5 or **it** or 9 | `0x05BE18` wake_timer_ask_next<br>`0x05B73C` wake_count_update |
| `0x0C47C1` | wake_time_wake_timer_count_margin | u8 | 9 | same | [3694] >= (**it** + -1)<br>[8EEE] = 5 or 7 or **it** | `0x05B5D8` wake_time_check<br>`0x05B73C` wake_count_update |
| `0x0C4B04` | device_bit_off_sequence_timer_wake_passes_limit | u32 | 112500 | same | [8EA0] >= **it** | `0x05AB44` device_bit_off_sequence |
| `0x0C5658` | wake_time_limit_low | f32 | 3600 | same | **it** or 5400 > 60000<br>near([3674], 60000, +-60) or near([3674], 60000 or **it**, +-60) = 0<br>**it** > 60000 | `0x05B5D8` wake_time_check<br>`0x05B73C` wake_count_update |
| `0x0C565C` | wake_time_limit_high | f32 | 5400 | same | 3600 or **it** > 60000<br>180 > 3600 or **it** | `0x05B5D8` wake_time_check<br>`0x05BB38` wake_timer_next_wait |
| `0x0D298C` | knock_cal_copy_knock_range_lo_value | u8 | 1 | same | [8DB0] = **it** | `0x058800` knock_cal_copy |
| `0x0D298D` | knock_cal_copy_knock_range_lo_slot_1_value | u8 | 1 | same | [8DB1] = **it** | `0x058800` knock_cal_copy |
| `0x0D298E` | knock_cal_copy_knock_range_lo_slot_2_value | u8 | 1 | same | [8DB2] = **it** | `0x058800` knock_cal_copy |
| `0x0D298F` | knock_cal_copy_knock_range_lo_slot_3_value | u8 | 1 | same | [8DB3] = **it** | `0x058800` knock_cal_copy |
| `0x0D2990` | knock_cal_copy_knock_range_hi_value | u8 | 2 | same | [8DB4] = **it** | `0x058800` knock_cal_copy |
| `0x0D2991` | knock_cal_copy_knock_range_hi_slot_1_value | u8 | 2 | same | [8DB5] = **it** | `0x058800` knock_cal_copy |
| `0x0D2992` | knock_cal_copy_knock_range_hi_slot_2_value | u8 | 2 | same | [8DB6] = **it** | `0x058800` knock_cal_copy |
| `0x0D2993` | knock_cal_copy_knock_range_hi_slot_3_value | u8 | 2 | same | [8DB7] = **it** | `0x058800` knock_cal_copy |
| `0x0D617B` | request_second_tip_in_latch_second_tip_in_wait_value | u8 | 13 | same | [85D6] = **it** | `0x04F9D8` request_second_tip_in_latch |
| `0x0D617C` | request_second_tip_in_latch_overrun_cut_tier_limit | u8 | 5 | same | [7C9A] >= **it** | `0x04F9D8` request_second_tip_in_latch |
| `0x0D617D` | idle_feedback_term_limiter_limit_1 | u8 | 1 | same | **it** = 0<br>**it** = 1 | `0x04FE00` idle_air_demand_calc |
| `0x0D620E` | request_rise_limits_by_gear_passes_since_gearbox_request_limit | u16 | 63 | same | [5E74] >= **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D626C` | idle_air_demand_idle_air_demand_clamped_value | f32 | 3 | same | [87A0] = **it** | `0x04FE00` idle_air_demand_calc |
| `0x0D63C4` | request_rise_limits_by_gear_request_rise_gear_factor_value_1 | f32 | 0.1 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63C8` | request_rise_limits_by_gear_request_rise_gear_factor_value_2 | f32 | 0.1 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63CC` | request_rise_limits_by_gear_request_rise_gear_factor_value_3 | f32 | 0.25 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63D0` | request_rise_limits_by_gear_request_rise_gear_factor_value_4 | f32 | 0.2 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63D4` | request_rise_limits_by_gear_request_rise_gear_factor_value_5 | f32 | 0.2 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63D8` | request_rise_limits_by_gear_request_rise_gear_factor_1_value_1 | f32 | 1 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63DC` | request_rise_limits_by_gear_request_rise_gear_factor_1_value_2 | f32 | 1 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63E0` | request_rise_limits_by_gear_request_rise_gear_factor_1_value_3 | f32 | 1.5 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63E4` | request_rise_limits_by_gear_request_rise_gear_factor_1_value_4 | f32 | 1.5 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63E8` | request_rise_limits_by_gear_request_rise_gear_factor_1_value_5 | f32 | 2 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63EC` | request_rise_limits_by_gear_request_rise_gear_factor_2_value_1 | f32 | 1.25 | same | [86F0] = **it** or 1.25 or 1.75 or 2 or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63F0` | request_rise_limits_by_gear_request_rise_gear_factor_2_value_2 | f32 | 1.25 | same | [86F0] = 1.25 or **it** or 1.75 or 2 or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63F4` | request_rise_limits_by_gear_request_rise_gear_factor_2_value_3 | f32 | 1.75 | same | [86F0] = 1.25 or 1.25 or **it** or 2 or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63F8` | request_rise_limits_by_gear_request_rise_gear_factor_2_value_4 | f32 | 2 | same | [86F0] = 1.25 or 1.25 or 1.75 or **it** or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6400` | request_rise_limits_by_gear_rise_factor_mode_steps_value | f32 | 1 | same | [86FC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6404` | request_rise_limits_by_gear_rise_factor_mode_threshold_1_value | f32 | 1 | same | [8700] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6408` | request_rise_limits_by_gear_rise_factor_mode_threshold_2_value | f32 | 2 | same | [8704] = **it** or 1 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D640C` | request_rise_limits_by_gear_rise_factor_1_second_tip_in_value_1 | f32 | 1 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6410` | request_rise_limits_by_gear_rise_factor_1_second_tip_in_value_2 | f32 | 2 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6414` | request_rise_limits_by_gear_rise_factor_1_second_tip_in_value_3 | f32 | 3 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6418` | request_rise_limits_by_gear_rise_factor_1_second_tip_in_value_4 | f32 | 3 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D641C` | request_rise_limits_by_gear_rise_factor_1_second_tip_in_value_5 | f32 | 3 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6420` | request_rise_limits_by_gear_rise_factor_2_second_tip_in_value_1 | f32 | 1 | same | [86F8] = **it** or 2 or 3 or 3 or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6424` | request_rise_limits_by_gear_rise_factor_2_second_tip_in_value_2 | f32 | 2 | same | [86F8] = 1 or **it** or 3 or 3 or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6428` | request_rise_limits_by_gear_rise_factor_2_second_tip_in_value_3 | f32 | 3 | same | [86F8] = 1 or 2 or **it** or 3 or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D642C` | request_rise_limits_by_gear_rise_factor_2_second_tip_in_value_4 | f32 | 3 | same | [86F8] = 1 or 2 or 3 or **it** or ? | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6434` | request_second_tip_in_latch_request_after_knock_cap_limit | f32 | 0.1 | same | \|[8570] - [85E4]\| > **it** | `0x04F9D8` request_second_tip_in_latch |
| `0x0D6448` | idle_air_sum_second_speed_limit | f32 | 255 | same | **it** > [65FC] | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D644C` | idle_air_sum_second_coolant_limit | f32 | 119 | same | **it** > [6350] | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D6450` | idle_air_sum_second_fn_out_limit_low | f32 | 100 | same | **it** > [7D68] | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D6454` | idle_air_sum_second_fn_out_limit_high | f32 | 110 | same | **it** > [7D68] | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D6458` | idle_air_sum_second_intake_air_temp_limit | f32 | 119 | same | **it** > [6364] | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D645C` | idle_air_sum_second_rpm_limit_low | f32 | 10000 | same | **it** > [6624] | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D6460` | idle_air_sum_second_rpm_limit_high | f32 | 11000 | same | **it** > [6624] | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D6464` | idle_air_sum_second_idle_air_hot_limit_step_down | f32 | 0 | same | [87D0] = max(([87D0] - **it**), [87A8])<br>returns max(([87D0] - **it**), [87A8]) or ? | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D6468` | idle_air_sum_second_idle_air_hot_limit_step_up | f32 | 0 | same | [87D0] = min(([87D0] + **it**), [87A8]) | `0x04FEF2` idle_air_sum_second_calc |
| `0x0D8A30` | knock_cal_copy_cam_0_angle_step_1_value | u8 | 0 | same | [8DC0] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A31` | knock_cal_copy_cam_1_angle_step_1_value | u8 | 6 | same | [8DC2] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A32` | knock_cal_copy_cam_0_angle_step_2_value | u8 | 12 | same | [8DC1] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A33` | knock_cal_copy_cam_1_angle_step_2_value | u8 | 18 | same | [8DC3] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A35` | cam_clean_strokes_cam_clean_half_passes_limit_1 | u8 | 3 | same | [91D9] >= **it** | `0x062310` cam_clean_strokes |
| `0x0D8A36` | cam_clean_strokes_cam_clean_half_passes_limit_2 | u8 | 3 | same | [91D9] >= **it** | `0x062310` cam_clean_strokes |
| `0x0D8A4F` | knock_cal_copy_cam_0_pulses_expected_value | u8 | 3 | same | [8DCC] = **it**<br>[8DCD] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A50` | knock_cal_copy_cam_0_count_value | u8 | 1 | same | [8DC8] = **it**<br>[8DC9] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A66` | tgv_slow_timers_tumble_valve_slow_divider_limit | u16 | 24 | same | [9108] >= **it** | `0x0606A6` tgv_slow_timers |
| `0x0D8ABA` | knock_cal_copy_throttle_sensor_1_high_limit_value | u16 | 63675 | same | [8DB8] = **it** | `0x058800` knock_cal_copy |
| `0x0D8ABC` | knock_cal_copy_throttle_sensor_1_low_limit_value | u16 | 3539 | same | [8DBC] = **it** | `0x058800` knock_cal_copy |
| `0x0D8ABE` | knock_cal_copy_throttle_sensor_2_high_limit_value | u16 | 63675 | same | [8DBA] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC0` | knock_cal_copy_throttle_sensor_2_low_limit_value | u16 | 15073 | same | [8DBE] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC2` | knock_cal_copy_pedal_window_high_value | u16 | 62692 | same | [8DA8] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC4` | knock_cal_copy_pedal_window_low_value | u16 | 3945 | same | [8DAC] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC6` | knock_cal_copy_pedal_sensor_2_high_limit_value | u16 | 62692 | same | [8DAA] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC8` | knock_cal_copy_pedal_sensor_2_low_limit_value | u16 | 3945 | same | [8DAE] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AE0` | knock_cal_copy_tumble_valve_1_scale_copy_value | f32 | 31.9444 | same | [8DD0] = **it**<br>[8DD4] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AE4` | knock_cal_copy_tumble_valve_1_offset_copy_value | f32 | 0 | same | [8DD8] = **it**<br>[8DDC] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AE8` | knock_cal_copy_pedal_sensor_1_scale_copy_value | f32 | 6.6 | same | [8DA0] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AEC` | knock_cal_copy_pedal_sensor_2_scale_copy_value | f32 | 6.6 | same | [8DA4] = **it** | `0x058800` knock_cal_copy |
| `0x0D8B00` | cam_clean_start_cam_duty_ch0_f32_value | f32 | 95 | same | [91C4] = **it**<br>[91C8] = **it** | `0x0622F0` cam_clean_start |
| `0x0D8B04` | cam_duty_select_cam_duty_ch0_f32_value_high | f32 | 9.36 | same | [91C4] = limit(**it**, 9.36 to 99.998)<br>[91C8] = limit(**it**, 9.36 to 99.998)<br>[91C4] = **it** | `0x061FEA` cam_duty_select<br>`0x062310` cam_clean_strokes |
| `0x0D9310` | fan_calm_cruise_limit_high | u8 | 165 | same | **it** = -91 | `0x059080` fan_calm_cruise |
| `0x0D9311` | fan_calm_cruise_limit_low | u8 | 0 | same | **it** = 90 | `0x059080` fan_calm_cruise |
| `0x0D9312` | fan_coasting_level_fan_level_for_coasting_value | u8 | 2 | same | [8E08] = **it**<br>returns **it** or 0 or [8E04] or [8E0D] | `0x058CA4` fan_coasting_level |
| `0x0D9314` | fan_calm_cruise_fan_calm_slow_passes_limit | u16 | 0 | same | [8E22] >= **it** | `0x059080` fan_calm_cruise |
| `0x0D9316` | fan_calm_cruise_fan_calm_wait_after_ac_value | u16 | 156 | same | [8E24] = **it** | `0x059080` fan_calm_cruise |
| `0x0D9318` | fan_calm_cruise_fan_calm_wait_after_load_value | u16 | 0 | same | [8E26] = **it**<br>[8E28] = **it** | `0x059080` fan_calm_cruise |
| `0x0D931A` | fan_calm_cruise_fan_calm_load_passes_limit | u16 | 219 | same | [8E2A] >= **it** | `0x059080` fan_calm_cruise |
| `0x0D931C` | fan_coasting_level_coasting_passes_limit | u16 | 1 | same | [8E20] >= **it** | `0x058CA4` fan_coasting_level |
| `0x0D931E` | fan_coasting_level_fan_passes_since_coasting_limit_high | u16 | 63 | same | [8E02] >= **it** | `0x058CA4` fan_coasting_level |
| `0x0D9320` | fan_coasting_level_fan_passes_since_coasting_limit_low | u16 | 0 | same | [8E04] >= **it** | `0x058CA4` fan_coasting_level |
| `0x0D9322` | fan_level_out_fan_level_1_passes_limit | u16 | 95 | same | [8E00] >= **it** | `0x058F08` radiator_fan_output_level |
| `0x0D9324` | fan_level_rx514_temperature_limit_low | f32 | 119 | same | **it** > [5EC4] | `0x058AC2` fan_level_choose |
| `0x0D9328` | fan_level_rx514_temperature_limit_high | f32 | 120 | same | **it** > [5EC4] | `0x058AC2` fan_level_choose |
| `0x0D9364` | fan_calm_cruise_speed_limit_1 | f32 | 40 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D9368` | fan_calm_cruise_speed_limit_2 | f32 | 45 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D936C` | fan_calm_cruise_speed_limit_3 | f32 | 90 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D9370` | fan_calm_cruise_speed_limit_4 | f32 | 105 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D9374` | fan_calm_cruise_outside_air_estimate_cell_limit_low | f32 | 32 | same | **it** > [2270] | `0x059080` fan_calm_cruise |
| `0x0D9378` | fan_calm_cruise_outside_air_estimate_cell_limit_high | f32 | 35 | same | **it** > [2270] | `0x059080` fan_calm_cruise |
| `0x0D937C` | fan_calm_cruise_rpm_limit_low | f32 | 2500 | same | **it** > [6624] | `0x059080` fan_calm_cruise |
| `0x0D9380` | fan_calm_cruise_rpm_limit_high | f32 | 3000 | same | **it** > [6624] | `0x059080` fan_calm_cruise |
| `0x0D9384` | fan_calm_cruise_load_limit_1 | f32 | 1 | same | **it** > [63F8] | `0x059080` fan_calm_cruise |
| `0x0D9388` | fan_calm_cruise_load_limit_2 | f32 | 1.2 | same | **it** > [63F8] | `0x059080` fan_calm_cruise |
| `0x0D938C` | fan_calm_cruise_load_limit_3 | f32 | 1 | same | **it** > [63F8] | `0x059080` fan_calm_cruise |
| `0x0D9390` | fan_calm_cruise_intake_air_temp_limit_low | f32 | 35 | same | **it** > [6364] | `0x059080` fan_calm_cruise |
| `0x0D9394` | fan_calm_cruise_intake_air_temp_limit_high | f32 | 40 | same | **it** > [6364] | `0x059080` fan_calm_cruise |
| `0x0D9398` | fan_coasting_level_speed_limit_low | f32 | 16 | same | **it** > [65FC] | `0x058CA4` fan_coasting_level |
| `0x0D939C` | fan_coasting_level_speed_limit_high | f32 | 20 | same | **it** > [65FC] | `0x058CA4` fan_coasting_level |
| `0x0D93A0` | fan_coasting_level_rpm_limit_low | f32 | 800 | same | **it** > [6624] | `0x058CA4` fan_coasting_level |
| `0x0D93A4` | fan_coasting_level_rpm_limit_high | f32 | 1100 | same | **it** > [6624] | `0x058CA4` fan_coasting_level |
| `0x0D93A8` | fan_coasting_level_coolant_limit_low | f32 | 89 | same | **it** > [6350] | `0x058CA4` fan_coasting_level |
| `0x0D93AC` | fan_coasting_level_coolant_limit_high | f32 | 90 | same | **it** > [6350] | `0x058CA4` fan_coasting_level |
| `0x0D93B0` | air_pump_valve_request_air_pump_on_passes_short_limit | u8 | 10 | same | [8E76] >= **it** | `0x059FB4` air_pump_valve_request |
| `0x0D93B1` | air_pump_start_block_limit_low | u8 | 1 | same | **it** = 0 | `0x05A066` air_pump_start_block_check |
| `0x0D93B2` | sai_pump_time_used_air_pump_runs_this_start_limit | u8 | 1 | same | [3664] >= **it** | `0x059564` sai_pump_time_used |
| `0x0D93B4` | sai_pump_time_used_air_pump_time_1_limit | u16 | 3125 | same | [365C] >= **it** | `0x059564` sai_pump_time_used |
| `0x0D93B6` | sai_pump_test_run_air_pump_test_passes_limit | u16 | 313 | same | [8E40] >= **it** | `0x059B42` sai_pump_test_run |
| `0x0D93B8` | air_pump_start_block_fuel_cut_passes_limit | u16 | 313 | same | [8E74] >= **it** | `0x05A066` air_pump_start_block_check |
| `0x0D93BA` | air_pump_start_block_limit_high | u16 | 78 | same | 0x0BEA98() > **it** | `0x05A066` air_pump_start_block_check |
| `0x0D93BC` | sai_pump_output_air_pump_on_passes_limit | u16 | 31 | same | [8E56] >= **it** | `0x059C3A` sai_pump_output |
| `0x0D93BE` | air_pump_valve_sequencer_passes_since_air_valve_1_limit | u16 | 3 | same | [8E82] >= **it**<br>[8E84] >= **it**<br>[8E86] >= **it** | `0x05A498` air_pump_valve_sequencer |
| `0x0D93C0` | sai_pump_conditions_battery_limit | f32 | 10.9 | same | **it** > [4130]<br>(**it** - 2) > [4130] | `0x059862` sai_pump_conditions |
| `0x0D93C4` | sai_pump_conditions_battery_margin | f32 | 2 | same | (10.9 - **it**) > [4130] | `0x059862` sai_pump_conditions |
| `0x0D93C8` | sai_pump_conditions_coldest_temp_since_start_limit_1 | f32 | 3 | same | 3 or **it** > [682C] | `0x059862` sai_pump_conditions |
| `0x0D93CC` | sai_pump_conditions_coldest_temp_since_start_limit_2 | f32 | 3 | same | **it** or 3 > [682C] | `0x059862` sai_pump_conditions |
| `0x0D93D0` | sai_pump_conditions_coldest_temp_since_start_limit_3 | f32 | 120 | same | **it** > [682C] | `0x059862` sai_pump_conditions |
| `0x0D93D4` | sai_pump_time_limits_air_pump_rise_expected_limit | f32 | 5 | same | [68D0] > **it** | `0x0596F8` sai_pump_time_limits |
| `0x0D93D8` | sai_cold_soak_flag_coolant_at_engine_stop_limit_1 | f32 | 25 | same | **it** > ([3654] - [8E38]) | `0x0597D4` sai_cold_soak_flag |
| `0x0D93DC` | sai_cold_soak_flag_coolant_at_engine_stop_limit_2 | f32 | 25 | same | **it** > ([3654] - [8E38]) | `0x0597D4` sai_cold_soak_flag |
| `0x0D93E0` | sai_valve_window_sai_coolant_at_start_limit_low | f32 | 0 | same | **it** > [8E38] | `0x059AE2` sai_valve_window |
| `0x0D93E4` | sai_valve_window_sai_coolant_at_start_limit_high | f32 | 60 | same | **it** > [8E38] | `0x059AE2` sai_valve_window |
| `0x0D93E8` | sai_valve_time_left_speed_limit | f32 | 4 | same | **it** > [65FC] | `0x0599FE` sai_valve_time_left |
| `0x0D93EC` | air_pump_valve_request_battery_limit | f32 | 10.9 | same | **it** > [4130]<br>(**it** - 2) > [4130] | `0x059FB4` air_pump_valve_request |
| `0x0D93F0` | air_pump_valve_request_battery_margin | f32 | 2 | same | (10.9 - **it**) > [4130] | `0x059FB4` air_pump_valve_request |
| `0x0D93F4` | air_pump_valve_request_air_pump_rise_expected_limit | f32 | 60 | same | [68E4] > **it** | `0x059FB4` air_pump_valve_request |
| `0x0D93F8` | air_pump_start_block_air_pump_airflow_limit_margin | f32 | 5 | same | ([8E6C] - **it**) > [63C4] | `0x05A066` air_pump_start_block_check |
| `0x0D93FC` | air_pump_start_block_outside_pressure_kept_mmhg_margin | f32 | 100 | same | ([2200] - [620C]) > ([8E70] + **it**) | `0x05A066` air_pump_start_block_check |
| `0x0D97E4` | device_bit_off_sequence_key_off_passes_shutdown_limit_high | u16 | 6 | same | [8E9C] >= **it** | `0x05AB44` device_bit_off_sequence |
| `0x0D97E6` | ignition_off_flag_32ms_key_off_passes_limit | u16 | 6 | same | [8EFE] >= **it** | `0x05CE9C` ignition_off_flag_32ms |
| `0x0D97E8` | device_bit_off_sequence_key_off_passes_shutdown_limit_low | u16 | 0 | same | [8E9C] >= **it** | `0x05AB44` device_bit_off_sequence |
| `0x0D97EC` | reinit_request_ack_scan_tool_setting_000_value | u8 | 4 | same | [8F0B] = **it** | `0x05D032` reinit_request_ack |
| `0x0D97F0` | scan_reply_rom_byte_number_1 | u8 | 138 | same | returns **it** | `0x05D1E0` scan_reply_rom_byte_D97F0 |
| `0x0D97F1` | scan_reply_rom_byte_number_2 | u8 | 18 | same | returns **it** | `0x05D1E6` scan_reply_rom_byte_D97F1 |
| `0x0D97F2` | scan_reply_rom_byte_number_3 | u8 | 88 | same | returns **it** | `0x05D1EC` scan_reply_rom_byte_D97F2 |
| `0x0D97F3` | scan_reply_rom_byte_number_4 | u8 | 112 | same | returns **it** | `0x05D1F2` scan_reply_rom_byte_D97F3 |
| `0x0D97F4` | scan_reply_rom_byte_number_5 | u8 | 7 | same | returns **it** | `0x05D1F8` scan_reply_rom_byte_D97F4 |
| `0x0D9858` | starter_key_on_starter_tries_left_value | u8 | 3 | same | [36C6] = **it** | `0x05F89C` starter_key_on |
| `0x0D985A` | starter_output_control_starter_on_passes_limit | u16 | 1250 | same | [9062] >= **it** | `0x05F954` starter_output_control |
| `0x0D985C` | starter_output_control_starter_on_no_request_passes_limit | u16 | 25 | same | [9060] >= **it** | `0x05F954` starter_output_control |
| `0x0D985E` | starter_no_pulse_flag_crank_no_cam_pulse_passes_limit | u16 | 63 | same | [9064] >= **it** | `0x05FE08` starter_no_pulse_flag |
| `0x0D9860` | starter_output_control_starter_second_output_left_limit | u16 | 6 | same | [36C2] > **it**<br>[36C2] = **it** | `0x05F954` starter_output_control<br>`0x05F89C` starter_key_on |
| `0x0D9862` | starter_output_control_passes_since_second_starter_limit | u16 | 13 | same | [906E] >= **it** | `0x05F954` starter_output_control |
| `0x0D9864` | starter_engine_runs_passes_over_rpm_starter_limit | u16 | 0 | same | [906A] >= **it** | `0x05FE7C` starter_engine_runs |
| `0x0D9866` | starter_switch_held_flag_starter_switch_held_passes_limit | u16 | 63 | same | [906C] >= **it** | `0x05FFEE` starter_switch_held_flag |
| `0x0D9868` | starter_second_output_engine_runs_passes_starter_limit | u16 | 0 | same | [9078] >= **it**<br>[9074] = **it** | `0x060044` starter_second_output |
| `0x0D986A` | starter_second_output_starter_second_output_passes_limit | u16 | 375 | same | [9076] >= **it** | `0x060044` starter_second_output |
| `0x0D9A3C` | rev_output_smoothing_run_passes | u16 | 250 | same | [67EC] >= **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A3E` | rev_output_smoothing_pick_rev_output_passes_since_limit | u16 | 625 | same | [9090] >= **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A40` | rev_output_smoothing_speed_max | f32 | 4 | same | **it** > [65FC] | `0x060392` rev_output_smoothing_pick |
| `0x0D9A44` | rev_output_smoothing_rpm_max | f32 | 1000 | same | **it** > [6624] | `0x060392` rev_output_smoothing_pick |
| `0x0D9A48` | rev_output_smoothing_7FBC_max | f32 | 65535 | same | **it** > [7FBC] | `0x060392` rev_output_smoothing_pick |
| `0x0D9A4C` | rev_output_smoothing_start | f32 | 1 | same | [9080] = **it** | `0x060308` rev_output_reset |
| `0x0D9A50` | rev_output_smoothing_0125 | f32 | 0.125 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A54` | rev_output_smoothing_1_A | f32 | 1 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A58` | rev_output_smoothing_005 | f32 | 0.05 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A5C` | rev_output_smoothing_0005 | f32 | 0.005 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A60` | rev_output_smoothing_1_B | f32 | 1 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9AC4` | cruise_blend_weight_limit | u8 | 0 | same | **it** >= 1<br>**it** > 4<br>**it** = 1 | `0x06114E` cruise_blend_weight_step |
| `0x0D9AC6` | tgv_first_position_tumble_closing_travel_passes_limit_high | u16 | 400 | same | [90AE] >= **it** | `0x060AC4` tgv_first_position |
| `0x0D9AC8` | tgv_first_position_tumble_closing_travel_passes_limit_low | u16 | 49 | same | [90AE] >= **it** | `0x060AC4` tgv_first_position |
| `0x0D9ACA` | tgv_first_position_tumble_opening_travel_passes_limit | u16 | 575 | same | [90AC] >= **it** | `0x060AC4` tgv_first_position |
| `0x0D9ACC` | tgv_command_from_cruise_tumble_opening_travel_passes_limit | u16 | 13 | same | [90AC] >= **it** | `0x060C04` tgv_command_from_cruise |
| `0x0D9ACE` | tgv_command_from_cruise_tgv_open_hold_time_limit | u16 | 100 | same | [90B6] > **it** | `0x060C04` tgv_command_from_cruise |
| `0x0D9AD0` | cruise_maps_valve_tumble_closing_travel_passes_limit | u16 | 25 | same | [90AE] >= **it**<br>[9106] >= **it**<br>[90AC] >= **it** | `0x0611EC` cruise_maps_valve_permit |
| `0x0D9AD2` | tgv_slow_timers_tgv_relief_pulse_time_limit | u16 | 1 | same | [90B8] >= **it** | `0x0606A6` tgv_slow_timers |
| `0x0D9AD4` | cruise_maps_neutral_timer_cruise_maps_neutral_edge_value_high | u16 | 375 | same | [90B0] = **it** | `0x060E50` cruise_maps_neutral_timer |
| `0x0D9AD6` | cruise_maps_neutral_timer_cruise_maps_neutral_edge_value_low | u16 | 250 | same | [90B0] = **it** | `0x060E50` cruise_maps_neutral_timer |
| `0x0D9AD8` | cruise_maps_arm_cruise_maps_wait_passes_limit | u16 | 250 | same | [90B2] >= **it** | `0x0610E6` cruise_maps_arm |
| `0x0D9ADA` | cruise_maps_arm_cruise_maps_passes_since_limit | u16 | 375 | same | [90B4] >= **it** | `0x0610E6` cruise_maps_arm |
| `0x0D9ADC` | tgv_key_off_sequence_tumble_opening_travel_passes_limit | u16 | 25 | same | [90AC] >= **it** | `0x061294` tgv_key_off_sequence |
| `0x0D9AE0` | tgv_motor_duty_out_limit | f32 | 4.2 | same | 100 > ([9094] * [9098]) or **it** | `0x06089C` tgv_motor_duty_out |
| `0x0D9AE4` | tgv_at_stop_flags_tgv_sensor_1_fresh_margin_high | f32 | 36 | same | [6468] > ([21BC] - **it**)<br>[646C] > ([21C4] - **it**) | `0x060912` tgv_at_stop_flags |
| `0x0D9AE8` | tgv_at_stop_flags_tgv_sensor_1_fresh_margin_low | f32 | 35 | same | [6468] > ([21BC] - **it**)<br>[646C] > ([21C4] - **it**) | `0x060912` tgv_at_stop_flags |
| `0x0D9AEC` | tgv_at_stop_flags_tumble_valve_closed_end_1_margin_low | f32 | -10 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C]<br>returns ([21B4] + **it**) | `0x060912` tgv_at_stop_flags |
| `0x0D9AF0` | tgv_at_stop_flags_tumble_valve_closed_end_1_margin_high | f32 | -5 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C] | `0x060912` tgv_at_stop_flags |
| `0x0D9AF4` | tgv_near_closed_flag_tumble_valve_closed_end_1_margin_low | f32 | 1 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C] | `0x0609DA` tgv_near_closed_flag |
| `0x0D9AF8` | tgv_near_closed_flag_tumble_valve_closed_end_1_margin_high | f32 | 2 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C] | `0x0609DA` tgv_near_closed_flag |
| `0x0D9AFC` | tgv_first_position_tgv_motor_duty_value_1 | f32 | 12.5 | same | [9094] = **it** | `0x060AC4` tgv_first_position |
| `0x0D9B00` | tgv_first_position_tgv_motor_duty_value_2 | f32 | 35 | same | [9094] = 15 or **it** or 15<br>[9094] = **it** | `0x060AC4` tgv_first_position<br>`0x060C04` tgv_command_from_cruise |
| `0x0D9B04` | tgv_first_position_tgv_motor_duty_value_3 | f32 | 15 | same | [9094] = 15 or 35 or **it**<br>[9094] = **it** | `0x060AC4` tgv_first_position<br>`0x060C04` tgv_command_from_cruise |
| `0x0D9B08` | tgv_first_position_tgv_motor_duty_value_4 | f32 | 15 | same | [9094] = **it** or 35 or 15<br>[9094] = **it** | `0x060AC4` tgv_first_position<br>`0x060C04` tgv_command_from_cruise |
| `0x0D9B0C` | tgv_first_position_tgv_motor_duty_value_5 | f32 | 15 | same | [9094] = **it** | `0x060AC4` tgv_first_position |
| `0x0D9B10` | tgv_command_from_cruise_rpm_for_cruise_maps_limit_low | f32 | 2900 | same | **it** > [90E8] | `0x060C04` tgv_command_from_cruise |
| `0x0D9B14` | tgv_command_from_cruise_rpm_for_cruise_maps_limit_high | f32 | 3000 | same | **it** > [90E8] | `0x060C04` tgv_command_from_cruise |
| `0x0D9B18` | tgv_command_from_cruise_tgv_motor_duty_value | f32 | 12.5 | same | [9094] = **it** or [90CC] | `0x060C04` tgv_command_from_cruise |
| `0x0D9B1C` | cruise_maps_valve_tgv_cycles_per_km_limit | f32 | 6.25 | same | **it** > [90A0] | `0x0611EC` cruise_maps_valve_permit |
| `0x0D9B20` | tgv_fault_park_tgv_motor_duty_value | f32 | 12.5 | same | [9094] = **it** | `0x0613C0` tgv_fault_park |
| `0x0D9B24` | tgv_start_open_wanted_cruise_decision_coolant_limit_low | f32 | -40 | same | **it** > [90E0] | `0x061468` tgv_start_open_wanted |
| `0x0D9B28` | tgv_start_open_wanted_cruise_decision_coolant_limit_high | f32 | 120 | same | **it** > [90E0] | `0x061468` tgv_start_open_wanted |
| `0x0D9B2C` | cruise_maps_arm_speed_for_cruise_maps_limit | f32 | 4 | same | **it** > [90EC] | `0x0610E6` cruise_maps_arm |
| `0x0D9B30` | cruise_condition_dwell_cruise_decision_coolant_limit | f32 | -40 | same | **it** > [90E0] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B34` | cruise_condition_dwell_airflow_for_cruise_maps_limit_low | f32 | 45 | same | **it** > [90F0] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B38` | cruise_condition_dwell_airflow_for_cruise_maps_limit_high | f32 | 50 | same | **it** > [90F0] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B3C` | cruise_condition_dwell_cruise_maps_intake_air_limit_margin | f32 | 1 | same | ([90FC] + **it**) > [90E4] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B40` | cruise_blend_weight_cruise_map_blend_weight_step_up | f32 | 0.008 | same | [90A8] = limit(([90A8] + **it**), 0 to 1) or ?<br>returns limit(([90A8] + **it**), 0 to 1) or ? | `0x06114E` cruise_blend_weight_step |
| `0x0D9B44` | cruise_blend_weight_cruise_map_blend_weight_step_down | f32 | 0.008 | same | ([90A8] - **it**)<br>limit(([90A8] + 0.008) or ([90A8] - **it**), 0 to 1) | `0x06114E` cruise_blend_weight_step |
| `0x0D9B48` | tgv_moves_per_km_tgv_km_kept_limit | f32 | 100 | same | near(max(([36D0] + ((([9100] / 1000) / 3600) * 64)), **it**), 0, +-0.01) = 0<br>[90A0] = min(((([36C8] + (1 + 1)) / (1 + 1)) / max(([36D0] + ((([9100] / 1000) / 3600) * 64)), **it**)), 100) or ?<br>returns min(((([36C8] + (1 + 1)) / (1 + 1)) / max(([36D0] + ((([9100] / 1000) / 3600) * 64)), **it**)), 100) or ? | `0x060608` tgv_moves_per_km |
| `0x0D9B4C` | tgv_key_off_sequence_coolant_at_wake_limit | f32 | -40 | same | **it** > [217C] | `0x061294` tgv_key_off_sequence |
| `0x0D9B50` | tgv_key_off_sequence_tgv_motor_duty_value | f32 | 25.1 | same | [9094] = **it** | `0x061294` tgv_key_off_sequence |
| `0x0D9E5C` | cam_duty_select_limit | u8 | 0 | same | **it** = 0 | `0x061FEA` cam_duty_select |
| `0x0D9E5D` | cam_feedback_terms_limit | u8 | 1 | same | **it** = 1 | `0x0623FE` cam_feedback_terms |
| `0x0D9E5E` | cam_target_runner_limit | u8 | 0 | same | **it** = 1<br>**it** = 2 | `0x06291E` cam_target_runner |
| `0x0D9E5F` | cam_target_cam_gate_speed_passes_limit | u8 | 0 | same | [927B] >= **it** | `0x06297E` cam_target_permit |
| `0x0D9E60` | cam_hold_duty_learn_limit | u8 | 0 | same | **it** = 0 | `0x062F08` cam_hold_duty_learn |
| `0x0D9E61` | cam_p_term_ch0_limit | u8 | 0 | same | **it** = 0 | `0x063150` cam_kick_ch0 |
| `0x0D9E62` | cam_valve_gain_correct_limit | u8 | 0 | same | **it** = 0 | `0x0633F8` cam_valve_gain_correct |
| `0x0D9E63` | cam_zero_flag_store_limit | u8 | 0 | same | **it** = 1 | `0x061F02` cam_zero_flag_store |
| `0x0D9E64` | cam_enable_state_run_passes_limit_low | u16 | 125 | same | [67EC] >= **it** | `0x061522` cam_enable_state |
| `0x0D9E66` | cam_target_from_maps_run_passes_limit | u16 | 1250 | same | [67EC] >= **it** | `0x062C42` cam_target_from_maps |
| `0x0D9E68` | cam_hold_duty_learn_cam_steady_target_passes_limit | u16 | 63 | same | [92A8] > **it** | `0x062F08` cam_hold_duty_learn |
| `0x0D9E6A` | cam_duty_window_latch_cam_duty_window_count_limit | u16 | 438 | same | [9132] >= **it** | `0x061652` cam_duty_window_latch |
| `0x0D9E6C` | cam_enable_state_run_passes_limit_high | u16 | 1250 | same | [67EC] >= **it** | `0x061522` cam_enable_state |
| `0x0D9E6E` | cam_enable_state_passes_since_50_c_cam_limit | u16 | 10 | same | [9130] >= **it** | `0x061522` cam_enable_state |
| `0x0D9E70` | cam_zero_steady_count_cams_still_passes_limit | u16 | 63 | same | [91B8] > **it** | `0x061DA0` cam_zero_steady_count |
| `0x0D9E72` | cam_zero_done_count_cam_rest_agree_passes_limit | u16 | 63 | same | [91BA] > **it** | `0x061E70` cam_zero_done_count |
| `0x0D9E74` | cam_duty_select_passes_cams_dropped_limit | u16 | 63 | same | [91D4] >= **it** | `0x061FEA` cam_duty_select |
| `0x0D9E78` | cam_enable_limits_coolant_limit_1 | f32 | 0 | same | **it** > [6350] | `0x0616F0` cam_enable_limits |
| `0x0D9E7C` | cam_enable_limits_coolant_limit_2 | f32 | 5 | same | **it** > [6350] | `0x0616F0` cam_enable_limits |
| `0x0D9E80` | cam_enable_limits_coolant_limit_3 | f32 | 110 | same | **it** > [6350] | `0x0616F0` cam_enable_limits |
| `0x0D9E84` | cam_enable_limits_coolant_limit_4 | f32 | 115 | same | **it** > [6350] | `0x0616F0` cam_enable_limits |
| `0x0D9E88` | cam_enable_limits_rpm_limit_1 | f32 | 200 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9E8C` | cam_enable_limits_rpm_limit_2 | f32 | 300 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9E90` | cam_enable_limits_rpm_limit_3 | f32 | 8500 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9E94` | cam_enable_limits_rpm_limit_4 | f32 | 8600 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9E98` | cam_duty_select_cam_duty_ch0_f32_value_low | f32 | 0 | same | [91C4] = **it**<br>[91C8] = **it** | `0x061FEA` cam_duty_select |
| `0x0D9E9C` | cam_feedback_terms_intake_air_temp_limit | f32 | 90 | same | **it** > [6364] | `0x0623FE` cam_feedback_terms |
| `0x0D9EA0` | cam_feedback_conditions_rpm_limit_low | f32 | 500 | same | [6624] > **it**<br>[6624] > (**it** - 50) | `0x06273A` cam_feedback_conditions |
| `0x0D9EA4` | cam_feedback_conditions_rpm_margin_high | f32 | 50 | same | [6624] > (500 - **it**) | `0x06273A` cam_feedback_conditions |
| `0x0D9EA8` | cam_feedback_conditions_cam_target_from_maps_mixed_limit_low | f32 | 2 | same | [924C] > **it** | `0x06273A` cam_feedback_conditions |
| `0x0D9EAC` | cam_feedback_conditions_cam_target_from_maps_mixed_limit_high | f32 | 3 | same | [924C] > **it** | `0x06273A` cam_feedback_conditions |
| `0x0D9EB0` | cam_feedback_conditions_rpm_limit_high | f32 | 3000 | same | **it** > [6624]<br>(**it** - 0) > [6624] | `0x06273A` cam_feedback_conditions |
| `0x0D9EB4` | cam_feedback_conditions_rpm_margin_low | f32 | 0 | same | (3000 - **it**) > [6624] | `0x06273A` cam_feedback_conditions |
| `0x0D9EB8` | cam_feedback_terms_cam_1_error_limit | f32 | 0.5 | same | \|[9184] - 0\| > **it**<br>\|[9188] - 0\| > **it** | `0x0623FE` cam_feedback_terms |
| `0x0D9EBC` | cam_feedback_terms_cam_1_error_speed_limit | f32 | 0.5 | same | \|[919C] - 0\| > **it**<br>\|[91A0] - 0\| > **it** | `0x0623FE` cam_feedback_terms |
| `0x0D9EC0` | cam_feedback_terms_speed_limit | f32 | 4 | same | **it** > [65FC] | `0x0623FE` cam_feedback_terms |
| `0x0D9EC4` | cam_feedback_terms_cam_error_part_0_factor | f32 | 1 | same | [91E0] = (([91E8] + [91F0]) * **it**)<br>[91E4] = (([91EC] + [91F4]) * **it**) | `0x0623FE` cam_feedback_terms |
| `0x0D9EC8` | cam_target_runner_cam_target_ch0_f32_value | f32 | 0 | same | [9244] = **it**<br>[9248] = 0 or **it** | `0x06291E` cam_target_runner |
| `0x0D9ECC` | cam_target_runner_cam_target_ch1_f32_value | f32 | 0 | same | [9248] = **it** or 0 | `0x06291E` cam_target_runner |
| `0x0D9ED0` | cam_target_lag_stage_cam_1_target_scaled_factor | f32 | 1 | same | [9250] = (0 + [9244] * **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9ED4` | cam_target_lag_stage_cam_1_target_scaled_value | f32 | 0 | same | [9250] = (**it** + [9244] * 1) | `0x062BB8` cam_target_lag_stage |
| `0x0D9ED8` | cam_target_lag_stage_cam_2_target_scaled_factor | f32 | 1 | same | [9254] = (0 + [9248] * **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EDC` | cam_target_lag_stage_cam_2_target_scaled_value | f32 | 0 | same | [9254] = (**it** + [9248] * 1) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EE0` | cam_target_lag_stage_cam_target_lagged_ch0_f32_smoothing | f32 | 1 | same | [9230] = smooth([9250], [9230], **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EE4` | cam_target_lag_stage_cam_2_target_in_use_smoothing | f32 | 1 | same | [9234] = smooth([9254], [9234], **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EE8` | cam_target_lag_stage_cam_1_target_smoothed_smoothing | f32 | 0.96875 | same | [9238] = smooth([9230], [9238], **it**)<br>[923C] = smooth([9234], [923C], **it**)<br>returns smooth([9234], [923C], **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EEC` | cam_target_from_maps_colder_of_start_and_intake_limit | f32 | 119 | same | **it** > [925C] | `0x062C42` cam_target_from_maps |
| `0x0D9EF0` | cam_target_from_maps_speed_limit_low | f32 | 4 | same | **it** > [65FC] | `0x062C42` cam_target_from_maps |
| `0x0D9EF4` | cam_target_from_maps_rpm_limit_low | f32 | 8000 | same | **it** > [6624] | `0x062C42` cam_target_from_maps |
| `0x0D9EF8` | cam_target_from_maps_rpm_limit_high | f32 | 8200 | same | **it** > [6624] | `0x062C42` cam_target_from_maps |
| `0x0D9EFC` | cam_target_from_maps_speed_limit_high | f32 | 300 | same | **it** > [65FC] | `0x062C42` cam_target_from_maps |
| `0x0D9F00` | cam_target_from_maps_cam_target_ch1_f32_value | f32 | 0 | same | [9248] = **it** | `0x062C42` cam_target_from_maps |
| `0x0D9F04` | cam_target_from_maps_cam_target_raw_value | f32 | 0 | same | [9240] = **it** | `0x062C42` cam_target_from_maps |
| `0x0D9F08` | cam_target_from_maps_cam_target_from_maps_mixed_value | f32 | 0 | same | [924C] = (**it** + [9240] * [9260]) | `0x062C42` cam_target_from_maps |
| `0x0D9F0C` | cam_target_speed_limit_1 | f32 | 0 | same | **it** > [65FC] | `0x06297E` cam_target_permit |
| `0x0D9F10` | cam_target_speed_limit_2 | f32 | 0 | same | **it** > [65FC] | `0x06297E` cam_target_permit |
| `0x0D9F14` | cam_target_pedal_limit | f32 | 100 | same | **it** > [64D8] | `0x06297E` cam_target_permit |
| `0x0D9F18` | cam_target_rpm_limit | f32 | 10000 | same | **it** > [6624] | `0x06297E` cam_target_permit |
| `0x0D9F1C` | cam_target_zero_standing_speed_limit | f32 | -10 | same | [65FC] > **it** | `0x062A46` cam_target_zero_standing_check |
| `0x0D9F20` | cam_target_zero_hot_stop_coolant_at_engine_stop_limit | f32 | 40 | same | **it** > ([3654] - [8E38]) | `0x062A8E` cam_target_zero_hot_stop_check |
| `0x0D9F24` | cam_hold_duty_learn_cam_target_lagged_ch0_f32_limit_high | f32 | 3 | same | [9230] > **it**<br>[9234] > **it** | `0x062F08` cam_hold_duty_learn |
| `0x0D9F28` | cam_hold_duty_learn_cam_target_lagged_ch0_f32_limit_low | f32 | 2 | same | **it** > \|[9230] - [9298]\|<br>**it** > \|[9234] - [929C]\| | `0x062F08` cam_hold_duty_learn |
| `0x0D9F2C` | cam_hold_duty_learn_cam_position_ch0_f32_limit | f32 | 2 | same | **it** > \|[9164] - [92A0]\|<br>**it** > \|[9168] - [92A4]\| | `0x062F08` cam_hold_duty_learn |
| `0x0D9F30` | cam_hold_duty_learn_cam_hold_duty_ch0_f32_limit | f32 | 0.1 | same | \|[9288] - [91C4]\| > **it**<br>\|[928C] - [91C8]\| > **it** | `0x062F08` cam_hold_duty_learn |
| `0x0D9F34` | cam_hold_duty_learn_cam_hold_duty_learned_0_smoothing | f32 | 0.01171 | same | [9280] = limit(smooth(([9280] + [91E0]), [9280], **it**), 24.4 to 52.8)<br>[9284] = limit(smooth(([9284] + [91E4]), [9284], **it**), 24.4 to 52.8)<br>returns limit(smooth(([9284] + [91E4]), [9284], **it**), 24.4 to 52.8) or ? | `0x062F08` cam_hold_duty_learn |
| `0x0D9F38` | cam_hold_duty_learn_cam_hold_duty_learned_0_floor | f32 | 24.4 | same | [9280] = limit(smooth(([9280] + [91E0]), [9280], 0.01171), **it** to 52.8)<br>[9284] = limit(smooth(([9284] + [91E4]), [9284], 0.01171), **it** to 52.8)<br>returns limit(smooth(([9284] + [91E4]), [9284], 0.01171), **it** to 52.8) or ? | `0x062F08` cam_hold_duty_learn |
| `0x0D9F3C` | cam_hold_duty_learn_cam_hold_duty_learned_0_ceiling | f32 | 52.8 | same | [9280] = limit(smooth(([9280] + [91E0]), [9280], 0.01171), 24.4 to **it**)<br>[9284] = limit(smooth(([9284] + [91E4]), [9284], 0.01171), 24.4 to **it**)<br>returns limit(smooth(([9284] + [91E4]), [9284], 0.01171), 24.4 to **it**) or ? | `0x062F08` cam_hold_duty_learn |
| `0x0D9F40` | cam_hold_duty_start_cam_hold_duty_learned_0_value | f32 | 40 | same | [9280] = **it**<br>[9284] = **it**<br>[9288] = **it** | `0x062EEC` cam_hold_duty_start |
| `0x0D9F44` | cam_p_term_ch0_cam_1_error_limit_low | f32 | -5 | same | **it** > [9184]<br>**it** > [9188] | `0x063150` cam_kick_ch0<br>`0x0631FC` cam_kick_ch1 |
| `0x0D9F48` | cam_p_term_ch0_cam_1_error_limit_high | f32 | 5 | same | [9184] > **it**<br>[9188] > **it** | `0x063150` cam_kick_ch0<br>`0x0631FC` cam_kick_ch1 |
| `0x0D9F4C` | cam_p_term_ch0_cam_error_fast_ch0_limit_low | f32 | -5 | same | **it** > [92BC]<br>**it** > [92C0] | `0x063150` cam_kick_ch0<br>`0x0631FC` cam_kick_ch1 |
| `0x0D9F50` | cam_p_term_ch0_cam_error_fast_ch0_limit_high | f32 | 5 | same | [92BC] > **it**<br>[92C0] > **it** | `0x063150` cam_kick_ch0<br>`0x0631FC` cam_kick_ch1 |
| `0x0D9F54` | cam_p_term_ch0_cam_1_quick_part_raw_factor | f32 | 1.25 | same | [92B4] = ([92BC] * **it**) or ([92BC] * (**it** or 1.5)) | `0x063150` cam_kick_ch0 |
| `0x0D9F58` | cam_p_term_ch1_cam_2_quick_part_raw_factor | f32 | 1.25 | same | [92B8] = ([92C0] * **it**) or ([92C0] * (**it** or 1.5)) | `0x0631FC` cam_kick_ch1 |
| `0x0D9F5C` | cam_p_term_ch0_cam_1_quick_part_raw_value | f32 | 1.5 | same | [92B4] = ([92BC] * 1.25) or ([92BC] * (1.25 or **it**)) | `0x063150` cam_kick_ch0 |
| `0x0D9F60` | cam_p_term_ch1_cam_2_quick_part_raw_value | f32 | 1.5 | same | [92B8] = ([92C0] * 1.25) or ([92C0] * (1.25 or **it**)) | `0x0631FC` cam_kick_ch1 |
| `0x0D9F64` | cam_p_term_ch0_cam_1_quick_duty_factor | f32 | 1 | same | [92AC] = ((([92B4] * [92D0]) * [92D4]) * **it**) | `0x063150` cam_kick_ch0 |
| `0x0D9F68` | cam_p_term_ch1_cam_2_quick_duty_factor | f32 | 1 | same | [92B0] = ((([92B8] * [92D0]) * [92D4]) * **it**) | `0x0631FC` cam_kick_ch1 |
| `0x0D9F6C` | cam_error_split_ch0_cam_error_slow_ch0_smoothing | f32 | 0.6 | same | [92C4] = limit(smooth([9184], [92C4], **it**), 0 to [9184]) or ? | `0x0632A8` cam_error_split_ch0 |
| `0x0D9F70` | cam_error_split_ch1_cam_2_error_slow_part_smoothing | f32 | 0.6 | same | [92C8] = limit(smooth([9188], [92C8], **it**), 0 to [9188]) or ? | `0x063312` cam_error_split_ch1 |
| `0x0D9F74` | cam_valve_gain_correct_cam_1_valve_current_error_limit_1 | f32 | 0 | same | [92F8] > **it**<br>[92FC] > **it** | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F78` | cam_valve_gain_correct_cam_1_valve_current_error_limit_2 | f32 | 0 | same | **it** > [92F8]<br>**it** > [92FC] | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F7C` | cam_valve_gain_correct_cam_valve_1_gain_ceiling | f32 | 16 | same | [92E0] = limit(1, 0 to **it**) or ?<br>[92E4] = limit(1, 0 to **it**) or ?<br>returns limit(1, 0 to **it**) or ? | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F80` | cam_valve_gain_correct_cam_valve_1_gain_floor | f32 | 0 | same | [92E0] = limit(1, **it** to 16) or ?<br>[92E4] = limit(1, **it** to 16) or ?<br>returns limit(1, **it** to 16) or ? | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F84` | cam_valve_gain_correct_cam_valve_1_gain_factor | f32 | 1 | same | [92E8] = (table 0AF808 * **it**) or table 0AF808<br>[92EC] = (table 0AF7F4 * **it**) or table 0AF7F4 | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F88` | cam_valve_current_error_cam_valve_1_current_smoothed_smoothing | f32 | 0.35 | same | [92F0] = smooth([643C], [92F0], **it**)<br>[92F4] = smooth([6448], [92F4], **it**)<br>returns smooth([6448], [92F4], **it**) | `0x0634F2` cam_valve_current_error |
| `0x0D9F8C` | cam_valve_expected_current_cam_valve_1_current_expected_step_up | f32 | 0 | same | [9300] = ([9308] + **it**)<br>[9304] = ([930C] + **it**) | `0x063550` cam_valve_expected_current |
| `0x0D9F90` | cam_duty_window_latch_cam_duty_ch0_f32_limit_high | f32 | 56 | same | [91C4] > **it**<br>[91C8] > **it** | `0x061652` cam_duty_window_latch |
| `0x0D9F94` | cam_duty_window_latch_cam_duty_ch0_f32_limit_low | f32 | 18 | same | **it** > [91C4]<br>**it** > [91C8] | `0x061652` cam_duty_window_latch |
| `0x0D9F98` | cam_enable_limits_rpm_limit_5 | f32 | 500 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9F9C` | cam_enable_limits_rpm_limit_6 | f32 | 600 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9FA0` | cam_enable_limits_rpm_limit_7 | f32 | 1100 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9FA4` | cam_enable_limits_rpm_limit_8 | f32 | 1200 | same | **it** > [6624] | `0x0616F0` cam_enable_limits |
| `0x0D9FA8` | cam_enable_state_coolant_limit_low | f32 | 50 | same | [6350] > **it**<br>**it** > [6350] | `0x061522` cam_enable_state<br>`0x061626` cam_warm_pass_count |
| `0x0D9FAC` | cam_enable_state_coolant_limit_high | f32 | 100 | same | [6350] > **it** | `0x061522` cam_enable_state |
| `0x0D9FB0` | cam_enable_state_speed_limit | f32 | 2 | same | **it** > [65FC] | `0x061522` cam_enable_state |
| `0x0D9FB4` | cam_angle_smooth_rpm_limit | f32 | 8000 | same | **it** > [6624] | `0x0618A8` cam_angle_smooth |
| `0x0D9FB8` | cam_angle_smooth_cam_angle_0_limit | f32 | 150 | same | a cell = limit(([44D4] + ?), 0 to **it**) or limit(?, 0 to **it**) | `0x0618A8` cam_angle_smooth |
| `0x0D9FBC` | cam_angle_smooth_limit_1 | f32 | 0.5 | same | a cell = smooth(?, ?, **it**) | `0x0618A8` cam_angle_smooth |
| `0x0D9FC0` | cam_angle_smooth_limit_2 | f32 | 0.9375 | same | a cell = smooth(?, ?, **it**) or smooth(?, ?, **it** or 0.9375) | `0x0618A8` cam_angle_smooth |
| `0x0D9FC4` | cam_angle_smooth_limit_3 | f32 | 0.9375 | same | a cell = smooth(?, ?, 0.9375) or smooth(?, ?, 0.9375 or **it**) | `0x0618A8` cam_angle_smooth |
| `0x0D9FC8` | cam_angle_smooth_limit_4 | f32 | -20 | same | a cell = limit((? - ?), **it** to 20)<br>returns limit((? - ?), **it** to 20) | `0x0618A8` cam_angle_smooth |
| `0x0D9FCC` | cam_angle_smooth_limit_5 | f32 | 20 | same | a cell = limit((? - ?), -20 to **it**)<br>returns limit((? - ?), -20 to **it**) | `0x0618A8` cam_angle_smooth |
| `0x0D9FD0` | cam_angle_above_zero_limit | f32 | 0.9375 | same | a cell = smooth(?, ?, **it**)<br>returns smooth(?, ?, **it**) | `0x061968` cam_angle_above_zero |
| `0x0D9FD4` | cam_error_from_target_limit | f32 | 0.9375 | same | a cell = smooth(?, ?, **it**)<br>returns smooth(?, ?, **it**) | `0x0619E0` cam_error_from_target |
| `0x0D9FD8` | cam_zero_rpm_flag_limit_low | f32 | 1100 | same | **it** > [6624] | `0x061F3C` cam_zero_rpm_flag |
| `0x0D9FDC` | cam_zero_rpm_flag_limit_high | f32 | 1200 | same | **it** > [6624] | `0x061F3C` cam_zero_rpm_flag |
| `0x0D9FE0` | cam_zero_learn_cam_1_angle_smoothed_limit | f32 | 50 | same | **it** > [914C]<br>**it** > [9150] | `0x061C20` cam_zero_learn |
| `0x0D9FE4` | cam_zero_learn_cam_angle_lagged_ch0_f32_limit_low | f32 | -0.2 | same | ([9154] - [36D8]) > **it**<br>([9158] - [36E0]) > **it** | `0x061C20` cam_zero_learn |
| `0x0D9FE8` | cam_zero_learn_cam_angle_lagged_ch0_f32_limit_high | f32 | 0.2 | same | **it** > ([9154] - [36D8])<br>**it** > ([9158] - [36E0]) | `0x061C20` cam_zero_learn |
| `0x0D9FEC` | cam_zero_learn_cam_zero_learned_ch0_floor | f32 | 0 | same | [36D8] = limit(smooth([9154], [36D8], 0.1875), **it** to 50) or ?<br>[36E0] = limit(smooth([9158], [36E0], 0.1875), **it** to 50) or ? | `0x061C20` cam_zero_learn |
| `0x0D9FF0` | cam_zero_learn_cam_zero_learned_ch0_ceiling | f32 | 50 | same | [36D8] = limit(smooth([9154], [36D8], 0.1875), 0 to **it**) or ?<br>[36E0] = limit(smooth([9158], [36E0], 0.1875), 0 to **it**) or ? | `0x061C20` cam_zero_learn |
| `0x0D9FF4` | cam_zero_learn_cam_zero_learned_ch0_smoothing | f32 | 0.1875 | same | [36D8] = limit(smooth([9154], [36D8], **it**), 0 to 50) or ?<br>[36E0] = limit(smooth([9158], [36E0], **it**), 0 to 50) or ? | `0x061C20` cam_zero_learn |
| `0x0D9FF8` | cam_zero_learn_cam_angle_lagged_ch0_f32_smoothing | f32 | 0.1875 | same | smooth([9154], [36D8], **it**)<br>smooth([9158], [36E0], **it**) | `0x061C20` cam_zero_learn |
| `0x0D9FFC` | cam_zero_reset_cam_zero_learned_ch0_value | f32 | 30 | same | [36D8] = **it** | `0x061B3C` cam_zero_reset |
| `0x0DA000` | cam_zero_reset_cam_zero_learned_ch1_value | f32 | 30 | same | [36E0] = **it** | `0x061B3C` cam_zero_reset |
| `0x0DA004` | cam_zero_steady_count_cam_1_angle_change_limit | f32 | 1 | same | \|[915C] - 0\| > **it**<br>\|[9160] - 0\| > **it** | `0x061DA0` cam_zero_steady_count |
| `0x0DA008` | cam_zero_done_count_cam_angle_lagged_ch0_f32_limit_low | f32 | -0.5 | same | ([9154] - [36D8]) > **it**<br>([9158] - [36E0]) > **it** | `0x061E70` cam_zero_done_count |
| `0x0DA00C` | cam_zero_done_count_cam_angle_lagged_ch0_f32_limit_high | f32 | 0.5 | same | **it** > ([9154] - [36D8])<br>**it** > ([9158] - [36E0]) | `0x061E70` cam_zero_done_count |
| `0x0DA010` | cam_duty_park_cam_duty_ch0_f32_value | f32 | 9.36 | same | [91C4] = **it**<br>[91C8] = **it**<br>[91C4] = limit((([9288] + [91E0]) + [92AC]), **it** to 99.998) | `0x061FD4` cam_duty_park<br>`0x061FEA` cam_duty_select |
| `0x0DA014` | cam_duty_select_cam_duty_ch0_f32_ceiling | f32 | 99.998 | same | [91C4] = limit((([9288] + [91E0]) + [92AC]), 9.36 to **it**)<br>[91C8] = limit((([928C] + [91E4]) + [92B0]), 9.36 to **it**)<br>[91C4] = limit(9.36, 9.36 to **it**) | `0x061FEA` cam_duty_select |

## Cells in the list

| Cell | Project name |
|---|---|
| `[217C]` | coolant_at_last_key_off |
| `[21AC]` | tumble_valve_closed_end_1 |
| `[21B4]` | tumble_valve_closed_end_2 |
| `[21BC]` | tumble_valve_open_end_1 |
| `[21C4]` | tumble_valve_open_end_2 |
| `[2200]` | outside_pressure_kept_mmhg |
| `[2270]` | outside_air_estimate_cell |
| `[3654]` | coolant_at_engine_stop_for_air_pump |
| `[365C]` | air_pump_time_1 |
| `[3664]` | air_pump_runs_this_start |
| `[3674]` | wake_timer_seconds |
| `[3694]` | wake_timer_count |
| `[36C2]` | starter_second_output_left |
| `[36C6]` | starter_tries_left |
| `[36C8]` | tgv_move_count_kept |
| `[36D0]` | tgv_km_kept |
| `[36D8]` | cam_zero_learned_ch0 |
| `[36E0]` | cam_zero_learned_ch1 |
| `[4130]` | battery_voltage |
| `[44D4]` | cam_angle_0 |
| `[5E74]` | passes_since_gearbox_request |
| `[5EC4]` | rx514_temperature |
| `[620C]` | manifold_pressure |
| `[6350]` | coolant_temp |
| `[6364]` | intake_air_temp |
| `[63C4]` | mass_airflow_gps |
| `[63F8]` | engine_load |
| `[643C]` | avcs_valve_1_current |
| `[6448]` | cam_valve_2_current |
| `[6468]` | tgv_sensor_1_fresh |
| `[646C]` | tgv_sensor_2_fresh |
| `[64D8]` | accel_pedal |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[67EC]` | passes_since_cranking |
| `[682C]` | coldest_temp_since_start_cell |
| `[68D0]` | air_pump_rise_expected_running |
| `[68E4]` | air_pump_rise_expected |
| `[7C9A]` | overrun_cut_tier |
| `[7D68]` | fn_03CD4A_out |
| `[7FBC]` | cold_start_retard |
| `[8570]` | request_after_knock_cap |
| `[8584]` | request_as_sport_pedal_percent |
| `[85D4]` | pedal_released_pass_count |
| `[85D6]` | second_tip_in_wait |
| `[85E4]` | requested_torque_after_ramps |
| `[86E8]` | request_rise_gear_factor_limits |
| `[86EC]` | request_rise_gear_factor_1 |
| `[86F0]` | request_rise_gear_factor_2 |
| `[86F4]` | rise_factor_1_second_tip_in |
| `[86F8]` | rise_factor_2_second_tip_in |
| `[86FC]` | rise_factor_mode_steps |
| `[8700]` | rise_factor_mode_threshold_1 |
| `[8704]` | rise_factor_mode_threshold_2 |
| `[87A0]` | idle_air_demand_clamped |
| `[87A8]` | idle_air_pedal_part |
| `[87D0]` | idle_air_hot_limit |
| `[8DA0]` | pedal_sensor_1_scale_copy |
| `[8DA4]` | pedal_sensor_2_scale_copy |
| `[8DA8]` | pedal_window_high |
| `[8DAA]` | pedal_sensor_2_high_limit_copy |
| `[8DAC]` | pedal_window_low |
| `[8DAE]` | pedal_sensor_2_low_limit_copy |
| `[8DB0]` | knock_range_lo |
| `[8DB1]` | knock_range_lo_slot_1 |
| `[8DB2]` | knock_range_lo_slot_2 |
| `[8DB3]` | knock_range_lo_slot_3 |
| `[8DB4]` | knock_range_hi |
| `[8DB5]` | knock_range_hi_slot_1 |
| `[8DB6]` | knock_range_hi_slot_2 |
| `[8DB7]` | knock_range_hi_slot_3 |
| `[8DB8]` | throttle_sensor_1_high_limit_copy |
| `[8DBA]` | throttle_sensor_2_high_limit_copy |
| `[8DBC]` | throttle_sensor_1_low_limit_copy |
| `[8DBE]` | throttle_sensor_2_low_limit_copy |
| `[8DC0]` | cam_0_angle_step_1 |
| `[8DC1]` | cam_0_angle_step_2 |
| `[8DC2]` | cam_1_angle_step_1 |
| `[8DC3]` | cam_1_angle_step_2 |
| `[8DC4]` | cam_2_angle_step_1 |
| `[8DC5]` | cam_2_angle_step_2 |
| `[8DC6]` | cam_3_angle_step_1 |
| `[8DC7]` | cam_3_angle_step_2 |
| `[8DC8]` | cam_0_count_step |
| `[8DC9]` | cam_1_count_step |
| `[8DCA]` | cam_2_count_step |
| `[8DCB]` | cam_3_count_step |
| `[8DCC]` | cam_0_pulses_expected |
| `[8DCD]` | cam_1_pulses_expected |
| `[8DCE]` | cam_2_pulses_expected |
| `[8DCF]` | cam_3_pulses_expected |
| `[8DD0]` | tumble_valve_1_scale_copy |
| `[8DD4]` | tumble_valve_2_scale_copy |
| `[8DD8]` | tumble_valve_1_offset_copy |
| `[8DDC]` | tumble_valve_2_offset_copy |
| `[8E00]` | radiator_fan_request_passes |
| `[8E02]` | fan_passes_since_coasting_ended |
| `[8E04]` | fan_passes_since_coasting_began |
| `[8E08]` | fan_level_for_coasting |
| `[8E0D]` | coasting_in_gear_warm |
| `[8E20]` | coasting_passes |
| `[8E22]` | fan_calm_slow_passes |
| `[8E24]` | fan_calm_wait_after_ac |
| `[8E26]` | fan_calm_wait_after_load |
| `[8E28]` | fan_calm_wait_after_long_load |
| `[8E2A]` | fan_calm_load_passes |
| `[8E38]` | sai_coolant_at_start |
| `[8E40]` | air_pump_test_passes |
| `[8E56]` | air_pump_on_passes_8E56 |
| `[8E6C]` | air_pump_airflow_limit |
| `[8E70]` | air_pump_vacuum_limit |
| `[8E74]` | fuel_cut_passes |
| `[8E76]` | air_pump_on_passes_short |
| `[8E82]` | passes_since_air_valve_1_opened |
| `[8E84]` | passes_since_air_valve_2_opened |
| `[8E86]` | passes_since_air_valve_opened |
| `[8E9C]` | key_off_passes_shutdown |
| `[8EA0]` | timer_wake_passes |
| `[8EEE]` | wake_ups_before_leak_test |
| `[8EFE]` | key_off_passes |
| `[8F0B]` | scan_tool_setting_000 |
| `[9060]` | starter_on_no_request_passes |
| `[9062]` | starter_on_passes |
| `[9064]` | crank_no_cam_pulse_passes |
| `[906A]` | passes_over_1000_rpm_starter |
| `[906C]` | starter_switch_held_passes |
| `[906E]` | passes_since_second_starter_output |
| `[9074]` | passes_since_starter_off |
| `[9076]` | starter_second_output_passes |
| `[9078]` | engine_runs_passes_starter |
| `[9080]` | rev_output_smoothing |
| `[9090]` | rev_output_passes_since_shift |
| `[9094]` | tgv_motor_duty |
| `[9098]` | tumble_motor_duty_factor |
| `[90A0]` | tgv_cycles_per_km |
| `[90A8]` | cruise_map_blend_weight |
| `[90AC]` | tumble_opening_travel_passes |
| `[90AE]` | tumble_closing_travel_passes |
| `[90B0]` | cruise_maps_neutral_edge_passes |
| `[90B2]` | cruise_maps_wait_passes |
| `[90B4]` | cruise_maps_passes_since_left |
| `[90B6]` | tgv_open_hold_time |
| `[90B8]` | tgv_relief_pulse_time |
| `[90CC]` | tumble_hold_duty_from_lower_valve |
| `[90E0]` | cruise_decision_coolant |
| `[90E4]` | intake_air_for_cruise_maps |
| `[90E8]` | rpm_for_cruise_maps |
| `[90EC]` | speed_for_cruise_maps |
| `[90F0]` | airflow_for_cruise_maps |
| `[90FC]` | cruise_maps_intake_air_limit |
| `[9100]` | tgv_km_remainder |
| `[9106]` | tumble_closing_travel_last_pass |
| `[9108]` | tumble_valve_slow_divider |
| `[9130]` | passes_since_50_c_cam |
| `[9132]` | cam_duty_window_count |
| `[914C]` | cam_1_angle_smoothed |
| `[9150]` | cam_2_angle_smoothed |
| `[9154]` | cam_angle_lagged_ch0_f32 |
| `[9158]` | cam_angle_lagged_ch1_f32 |
| `[915C]` | cam_1_angle_change |
| `[9160]` | cam_2_angle_change |
| `[9164]` | cam_position_ch0_f32 |
| `[9168]` | cam_position_ch1_f32 |
| `[9184]` | cam_1_error |
| `[9188]` | cam_2_error |
| `[919C]` | cam_1_error_speed |
| `[91A0]` | cam_2_error_speed |
| `[91B8]` | cams_still_passes |
| `[91BA]` | cam_rest_agree_passes |
| `[91C4]` | cam_duty_ch0_f32 |
| `[91C8]` | cam_duty_ch1_f32 |
| `[91D4]` | passes_cams_dropped |
| `[91D9]` | cam_clean_half_passes |
| `[91E0]` | cam_error_part_0 |
| `[91E4]` | cam_2_duty_correction |
| `[91E8]` | cam_1_duty_from_error |
| `[91EC]` | cam_2_duty_from_error |
| `[91F0]` | cam_1_duty_from_error_speed |
| `[91F4]` | cam_2_duty_from_error_speed |
| `[9230]` | cam_target_lagged_ch0_f32 |
| `[9234]` | cam_2_target_in_use |
| `[9238]` | cam_1_target_smoothed |
| `[923C]` | cam_2_target_smoothed |
| `[9240]` | cam_target_raw |
| `[9244]` | cam_target_ch0_f32 |
| `[9248]` | cam_target_ch1_f32 |
| `[924C]` | cam_target_from_maps_mixed |
| `[9250]` | cam_1_target_scaled |
| `[9254]` | cam_2_target_scaled |
| `[925C]` | colder_of_start_and_intake_air |
| `[9260]` | cam_target_coolant_factor |
| `[927B]` | cam_gate_speed_passes |
| `[9280]` | cam_hold_duty_learned_0 |
| `[9284]` | cam_2_hold_duty_work |
| `[9288]` | cam_hold_duty_ch0_f32 |
| `[928C]` | cam_hold_duty_ch1_f32 |
| `[9298]` | cam_1_target_smoothed_last_pass |
| `[929C]` | cam_2_target_smoothed_last_pass |
| `[92A0]` | cam_1_angle_last_pass |
| `[92A4]` | cam_2_angle_last_pass |
| `[92A8]` | cam_steady_target_passes |
| `[92AC]` | cam_1_quick_duty |
| `[92B0]` | cam_2_quick_duty |
| `[92B4]` | cam_1_quick_part_raw |
| `[92B8]` | cam_2_quick_part_raw |
| `[92BC]` | cam_error_fast_ch0 |
| `[92C0]` | cam_error_fast_ch1 |
| `[92C4]` | cam_error_slow_ch0 |
| `[92C8]` | cam_2_error_slow_part |
| `[92D0]` | cam_2_quick_duty_rpm_factor |
| `[92D4]` | cam_2_quick_duty_coolant_factor |
| `[92E0]` | cam_valve_1_gain |
| `[92E4]` | cam_valve_2_gain |
| `[92E8]` | cam_valve_1_gain_step |
| `[92EC]` | cam_valve_2_gain_step |
| `[92F0]` | cam_valve_1_current_smoothed |
| `[92F4]` | cam_valve_2_current_smoothed |
| `[92F8]` | cam_1_valve_current_error |
| `[92FC]` | cam_2_valve_current_error |
| `[9300]` | cam_valve_1_current_expected |
| `[9304]` | cam_valve_2_current_expected |
| `[9308]` | cam_valve_1_current_table_value |
| `[930C]` | cam_valve_2_current_table_value |
| `[BF90]` |  |
| `[BF91]` |  |
| `[BF92]` |  |
| `[BF93]` |  |
| `[BF94]` |  |
| `[BF95]` |  |
| `[BF96]` |  |
| `[BF97]` |  |
