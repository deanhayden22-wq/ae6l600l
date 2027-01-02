# Numbers no definition names: Boost, cams, fuel pump, fans, air pump

350 single numbers read by the code at `0x047000`..`0x065FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow.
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

| Address | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|
| `0x0C0000` | u8 | 65 | same | [BF90] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0001` | u8 | 69 | same | [BF91] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0002` | u8 | 53 | same | [BF92] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0003` | u8 | 76 | same | [BF93] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0004` | u8 | 54 | same | [BF94] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0005` | u8 | 48 | same | [BF95] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0006` | u8 | 48 | same | [BF96] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0007` | u8 | 76 | same | [BF97] = **it** | `0x05CF7C` rom_stamp_copy_BF90 |
| `0x0C0110` | u8 | 2 | same | [8DCE] = **it**<br>[8DCF] = **it** | `0x058800` knock_cal_copy |
| `0x0C0111` | u8 | 3 | same | [8DCA] = **it**<br>[8DCB] = **it** | `0x058800` knock_cal_copy |
| `0x0C0112` | u8 | 2 | same | [8DC4] = **it** | `0x058800` knock_cal_copy |
| `0x0C0113` | u8 | 8 | same | [8DC6] = **it** | `0x058800` knock_cal_copy |
| `0x0C0114` | u8 | 14 | same | [8DC5] = **it** | `0x058800` knock_cal_copy |
| `0x0C0115` | u8 | 20 | same | [8DC7] = **it** | `0x058800` knock_cal_copy |
| `0x0C306A` | u16 | 62 | same | 0x0BEA98() > (**it** + 15) | `0x059564` sai_pump_time_used |
| `0x0C306E` | u16 | 15 | same | 0x0BEA98() > (62 + **it**) | `0x059564` sai_pump_time_used |
| `0x0C30B0` | u16 | 3 | same | [85D4] >= **it**<br>[85D4] = **it** | `0x04FBE0` accel_released_flag_85D7_update<br>`0x04F574` torque_request_block_init |
| `0x0C3444` | f32 | 0.001 | same | **it** or 0.001 > [8584] | `0x04FBE0` accel_released_flag_85D7_update |
| `0x0C3448` | f32 | 0.001 | same | 0.001 or **it** > [8584] | `0x04FBE0` accel_released_flag_85D7_update |
| `0x0C344C` | f32 | 0.252 | same | **it** or 0.252 > [8584] | `0x04FBE0` accel_released_flag_85D7_update |
| `0x0C3450` | f32 | 0.252 | same | 0.252 or **it** > [8584] | `0x04FBE0` accel_released_flag_85D7_update |
| `0x0C47BD` | u8 | 0 | same | **it** = 0 | `0x05B82E` wake_timer_first_setting |
| `0x0C47BF` | u8 | 5 | same | **it** >= 2<br>[3694] = **it**<br>[8EEE] = **it** or 7 or 9 | `0x05BB38` wake_timer_next_wait<br>`0x05BE18` wake_timer_ask_next<br>`0x05B73C` update_cnt_3694_lim_8EEE |
| `0x0C47C0` | u8 | 7 | same | [3694] = **it**<br>[8EEE] = 5 or **it** or 9 | `0x05BE18` wake_timer_ask_next<br>`0x05B73C` update_cnt_3694_lim_8EEE |
| `0x0C47C1` | u8 | 9 | same | [3694] >= (**it** + -1)<br>[8EEE] = 5 or 7 or **it** | `0x05B5D8` window_test_to_8EDA<br>`0x05B73C` update_cnt_3694_lim_8EEE |
| `0x0C4B04` | u32 | 112500 | same | [8EA0] >= **it** | `0x05AB44` device_bit_off_sequence |
| `0x0C5658` | f32 | 3600 | same | **it** or 5400 > 60000<br>near([3674], 60000, +-60) or near([3674], 60000 or **it**, +-60) = 0<br>**it** > 60000 | `0x05B5D8` window_test_to_8EDA<br>`0x05B73C` update_cnt_3694_lim_8EEE |
| `0x0C565C` | f32 | 5400 | same | 3600 or **it** > 60000<br>180 > 3600 or **it** | `0x05B5D8` window_test_to_8EDA<br>`0x05BB38` wake_timer_next_wait |
| `0x0D298C` | u8 | 1 | same | [8DB0] = **it** | `0x058800` knock_cal_copy |
| `0x0D298D` | u8 | 1 | same | [8DB1] = **it** | `0x058800` knock_cal_copy |
| `0x0D298E` | u8 | 1 | same | [8DB2] = **it** | `0x058800` knock_cal_copy |
| `0x0D298F` | u8 | 1 | same | [8DB3] = **it** | `0x058800` knock_cal_copy |
| `0x0D2990` | u8 | 2 | same | [8DB4] = **it** | `0x058800` knock_cal_copy |
| `0x0D2991` | u8 | 2 | same | [8DB5] = **it** | `0x058800` knock_cal_copy |
| `0x0D2992` | u8 | 2 | same | [8DB6] = **it** | `0x058800` knock_cal_copy |
| `0x0D2993` | u8 | 2 | same | [8DB7] = **it** | `0x058800` knock_cal_copy |
| `0x0D617B` | u8 | 13 | same | [85D6] = **it** | `0x04F9D8` request_second_tip_in_latch |
| `0x0D617C` | u8 | 5 | same | [7C9A] >= **it** | `0x04F9D8` request_second_tip_in_latch |
| `0x0D617D` | u8 | 1 | same | **it** = 0<br>**it** = 1 | `0x04FE00` idle_air_demand_87B0 |
| `0x0D620E` | u16 | 63 | same | [5E74] >= **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D626C` | f32 | 3 | same | [87A0] = **it** | `0x04FE00` idle_air_demand_87B0 |
| `0x0D63C4` | f32 | 0.1 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63C8` | f32 | 0.1 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63CC` | f32 | 0.25 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63D0` | f32 | 0.2 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63D4` | f32 | 0.2 | same | [86E8] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63D8` | f32 | 1 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63DC` | f32 | 1 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63E0` | f32 | 1.5 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63E4` | f32 | 1.5 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63E8` | f32 | 2 | same | [86EC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63EC` | f32 | 1.25 | same | [86F0] = **it** or 1.25 or 1.75 or 2 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63F0` | f32 | 1.25 | same | [86F0] = 1.25 or **it** or 1.75 or 2 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63F4` | f32 | 1.75 | same | [86F0] = 1.25 or 1.25 or **it** or 2 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D63F8` | f32 | 2 | same | [86F0] = 1.25 or 1.25 or 1.75 or **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6400` | f32 | 1 | same | [86FC] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6404` | f32 | 1 | same | [8700] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6408` | f32 | 2 | same | [8704] = **it** or 1 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D640C` | f32 | 1 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6410` | f32 | 2 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6414` | f32 | 3 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6418` | f32 | 3 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D641C` | f32 | 3 | same | [86F4] = **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6420` | f32 | 1 | same | [86F8] = **it** or 2 or 3 or 3 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6424` | f32 | 2 | same | [86F8] = 1 or **it** or 3 or 3 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6428` | f32 | 3 | same | [86F8] = 1 or 2 or **it** or 3 | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D642C` | f32 | 3 | same | [86F8] = 1 or 2 or 3 or **it** | `0x04F6E8` request_rise_limits_by_gear |
| `0x0D6434` | f32 | 0.1 | same | \|[8570] - [85E4]\| > **it** | `0x04F9D8` request_second_tip_in_latch |
| `0x0D6448` | f32 | 255 | same | **it** > [65FC] | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D644C` | f32 | 119 | same | **it** > [6350] | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D6450` | f32 | 100 | same | **it** > [7D68] | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D6454` | f32 | 110 | same | **it** > [7D68] | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D6458` | f32 | 119 | same | **it** > [6364] | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D645C` | f32 | 10000 | same | **it** > [6624] | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D6460` | f32 | 11000 | same | **it** > [6624] | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D6464` | f32 | 0 | same | [87D0] = max(([87D0] - **it**), [87A8])<br>returns max(([87D0] - **it**), [87A8]) | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D6468` | f32 | 0 | same | [87D0] = min(([87D0] + **it**), [87A8]) | `0x04FEF2` idle_air_sum_with_floor_addend_87CC |
| `0x0D8A30` | u8 | 0 | same | [8DC0] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A31` | u8 | 6 | same | [8DC2] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A32` | u8 | 12 | same | [8DC1] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A33` | u8 | 18 | same | [8DC3] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A35` | u8 | 3 | same | [91D9] >= **it** | `0x062310` cam_clean_strokes |
| `0x0D8A36` | u8 | 3 | same | [91D9] >= **it** | `0x062310` cam_clean_strokes |
| `0x0D8A4F` | u8 | 3 | same | [8DCC] = **it**<br>[8DCD] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A50` | u8 | 1 | same | [8DC8] = **it**<br>[8DC9] = **it** | `0x058800` knock_cal_copy |
| `0x0D8A66` | u16 | 24 | same | [9108] >= **it** | `0x0606A6` tgv_slow_timers |
| `0x0D8ABA` | u16 | 63675 | same | [8DB8] = **it** | `0x058800` knock_cal_copy |
| `0x0D8ABC` | u16 | 3539 | same | [8DBC] = **it** | `0x058800` knock_cal_copy |
| `0x0D8ABE` | u16 | 63675 | same | [8DBA] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC0` | u16 | 15073 | same | [8DBE] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC2` | u16 | 62692 | same | [8DA8] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC4` | u16 | 3945 | same | [8DAC] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC6` | u16 | 62692 | same | [8DAA] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AC8` | u16 | 3945 | same | [8DAE] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AE0` | f32 | 31.9444 | same | [8DD0] = **it**<br>[8DD4] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AE4` | f32 | 0 | same | [8DD8] = **it**<br>[8DDC] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AE8` | f32 | 6.6 | same | [8DA0] = **it** | `0x058800` knock_cal_copy |
| `0x0D8AEC` | f32 | 6.6 | same | [8DA4] = **it** | `0x058800` knock_cal_copy |
| `0x0D8B00` | f32 | 95 | same | [91C4] = **it**<br>[91C8] = **it** | `0x0622F0` |
| `0x0D8B04` | f32 | 9.36 | same | [91C4] = limit(**it**, 9.36 to 99.998)<br>[91C8] = limit(**it**, 9.36 to 99.998)<br>[91C4] = **it** | `0x061FEA` cam_duty_select<br>`0x062310` cam_clean_strokes |
| `0x0D9310` | u8 | 165 | same | **it** = -91 | `0x059080` fan_calm_cruise |
| `0x0D9311` | u8 | 0 | same | **it** = 90 | `0x059080` fan_calm_cruise |
| `0x0D9312` | u8 | 2 | same | [8E08] = **it**<br>returns **it** or 0 or [8E04] or [8E0D] | `0x058CA4` fan_coasting_level |
| `0x0D9314` | u16 | 0 | same | [8E22] >= **it** | `0x059080` fan_calm_cruise |
| `0x0D9316` | u16 | 156 | same | [8E24] = **it** | `0x059080` fan_calm_cruise |
| `0x0D9318` | u16 | 0 | same | [8E26] = **it**<br>[8E28] = **it** | `0x059080` fan_calm_cruise |
| `0x0D931A` | u16 | 219 | same | [8E2A] >= **it** | `0x059080` fan_calm_cruise |
| `0x0D931C` | u16 | 1 | same | [8E20] >= **it** | `0x058CA4` fan_coasting_level |
| `0x0D931E` | u16 | 63 | same | [8E02] >= **it** | `0x058CA4` fan_coasting_level |
| `0x0D9320` | u16 | 0 | same | [8E04] >= **it** | `0x058CA4` fan_coasting_level |
| `0x0D9322` | u16 | 95 | same | [8E00] >= **it** | `0x058F08` fan_level_out |
| `0x0D9324` | f32 | 119 | same | **it** > [5EC4] | `0x058AC2` fan_level |
| `0x0D9328` | f32 | 120 | same | **it** > [5EC4] | `0x058AC2` fan_level |
| `0x0D9364` | f32 | 40 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D9368` | f32 | 45 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D936C` | f32 | 90 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D9370` | f32 | 105 | same | **it** > [65FC] | `0x059080` fan_calm_cruise |
| `0x0D9374` | f32 | 32 | same | **it** > [2270] | `0x059080` fan_calm_cruise |
| `0x0D9378` | f32 | 35 | same | **it** > [2270] | `0x059080` fan_calm_cruise |
| `0x0D937C` | f32 | 2500 | same | **it** > [6624] | `0x059080` fan_calm_cruise |
| `0x0D9380` | f32 | 3000 | same | **it** > [6624] | `0x059080` fan_calm_cruise |
| `0x0D9384` | f32 | 1 | same | **it** > [63F8] | `0x059080` fan_calm_cruise |
| `0x0D9388` | f32 | 1.2 | same | **it** > [63F8] | `0x059080` fan_calm_cruise |
| `0x0D938C` | f32 | 1 | same | **it** > [63F8] | `0x059080` fan_calm_cruise |
| `0x0D9390` | f32 | 35 | same | **it** > [6364] | `0x059080` fan_calm_cruise |
| `0x0D9394` | f32 | 40 | same | **it** > [6364] | `0x059080` fan_calm_cruise |
| `0x0D9398` | f32 | 16 | same | **it** > [65FC] | `0x058CA4` fan_coasting_level |
| `0x0D939C` | f32 | 20 | same | **it** > [65FC] | `0x058CA4` fan_coasting_level |
| `0x0D93A0` | f32 | 800 | same | **it** > [6624] | `0x058CA4` fan_coasting_level |
| `0x0D93A4` | f32 | 1100 | same | **it** > [6624] | `0x058CA4` fan_coasting_level |
| `0x0D93A8` | f32 | 89 | same | **it** > [6350] | `0x058CA4` fan_coasting_level |
| `0x0D93AC` | f32 | 90 | same | **it** > [6350] | `0x058CA4` fan_coasting_level |
| `0x0D93B0` | u8 | 10 | same | [8E76] >= **it** | `0x059FB4` sai_request_8E64 |
| `0x0D93B1` | u8 | 1 | same | **it** = 0 | `0x05A066` request_byte_8E65 |
| `0x0D93B2` | u8 | 1 | same | [3664] >= **it** | `0x059564` sai_pump_time_used |
| `0x0D93B4` | u16 | 3125 | same | [365C] >= **it** | `0x059564` sai_pump_time_used |
| `0x0D93B6` | u16 | 313 | same | [8E40] >= **it** | `0x059B42` sai_pump_test_run |
| `0x0D93B8` | u16 | 313 | same | [8E74] >= **it** | `0x05A066` request_byte_8E65 |
| `0x0D93BA` | u16 | 78 | same | 0x0BEA98() > **it** | `0x05A066` request_byte_8E65 |
| `0x0D93BC` | u16 | 31 | same | [8E56] >= **it** | `0x059C3A` sai_pump_output |
| `0x0D93BE` | u16 | 3 | same | [8E82] >= **it**<br>[8E84] >= **it**<br>[8E86] >= **it** | `0x05A498` output_sequencer_8E7E |
| `0x0D93C0` | f32 | 10.9 | same | **it** > [4130]<br>(**it** - 2) > [4130] | `0x059862` sai_pump_conditions |
| `0x0D93C4` | f32 | 2 | same | (10.9 - **it**) > [4130] | `0x059862` sai_pump_conditions |
| `0x0D93C8` | f32 | 3 | same | 3 or **it** > [682C] | `0x059862` sai_pump_conditions |
| `0x0D93CC` | f32 | 3 | same | **it** or 3 > [682C] | `0x059862` sai_pump_conditions |
| `0x0D93D0` | f32 | 120 | same | **it** > [682C] | `0x059862` sai_pump_conditions |
| `0x0D93D4` | f32 | 5 | same | [68D0] > **it** | `0x0596F8` sai_pump_time_limits |
| `0x0D93D8` | f32 | 25 | same | **it** > ([3654] - [8E38]) | `0x0597D4` sai_cold_soak_flag |
| `0x0D93DC` | f32 | 25 | same | **it** > ([3654] - [8E38]) | `0x0597D4` sai_cold_soak_flag |
| `0x0D93E0` | f32 | 0 | same | **it** > [8E38] | `0x059AE2` sai_valve_window |
| `0x0D93E4` | f32 | 60 | same | **it** > [8E38] | `0x059AE2` sai_valve_window |
| `0x0D93E8` | f32 | 4 | same | **it** > [65FC] | `0x0599FE` sai_valve_time_left |
| `0x0D93EC` | f32 | 10.9 | same | **it** > [4130]<br>(**it** - 2) > [4130] | `0x059FB4` sai_request_8E64 |
| `0x0D93F0` | f32 | 2 | same | (10.9 - **it**) > [4130] | `0x059FB4` sai_request_8E64 |
| `0x0D93F4` | f32 | 60 | same | [68E4] > **it** | `0x059FB4` sai_request_8E64 |
| `0x0D93F8` | f32 | 5 | same | ([8E6C] - **it**) > [63C4] | `0x05A066` request_byte_8E65 |
| `0x0D93FC` | f32 | 100 | same | ([2200] - [620C]) > ([8E70] + **it**) | `0x05A066` request_byte_8E65 |
| `0x0D97E4` | u16 | 6 | same | [8E9C] >= **it** | `0x05AB44` device_bit_off_sequence |
| `0x0D97E6` | u16 | 6 | same | [8EFE] >= **it** | `0x05CE9C` ignition_off_flag_32ms |
| `0x0D97E8` | u16 | 0 | same | [8E9C] >= **it** | `0x05AB44` device_bit_off_sequence |
| `0x0D97EC` | u8 | 4 | same | [8F0B] = **it** | `0x05D032` reinit_request_ack |
| `0x0D97F0` | u8 | 138 | same | returns **it** | `0x05D1E0` |
| `0x0D97F1` | u8 | 18 | same | returns **it** | `0x05D1E6` |
| `0x0D97F2` | u8 | 88 | same | returns **it** | `0x05D1EC` |
| `0x0D97F3` | u8 | 112 | same | returns **it** | `0x05D1F2` |
| `0x0D97F4` | u8 | 7 | same | returns **it** | `0x05D1F8` |
| `0x0D9858` | u8 | 3 | same | [36C6] = **it** | `0x05F89C` starter_key_on |
| `0x0D985A` | u16 | 1250 | same | [9062] >= **it** | `0x05F954` starter_output_control |
| `0x0D985C` | u16 | 25 | same | [9060] >= **it** | `0x05F954` starter_output_control |
| `0x0D985E` | u16 | 63 | same | [9064] >= **it** | `0x05FE08` starter_no_pulse_flag |
| `0x0D9860` | u16 | 6 | same | [36C2] > **it**<br>[36C2] = **it** | `0x05F954` starter_output_control<br>`0x05F89C` starter_key_on |
| `0x0D9862` | u16 | 13 | same | [906E] >= **it** | `0x05F954` starter_output_control |
| `0x0D9864` | u16 | 0 | same | [906A] >= **it** | `0x05FE7C` starter_engine_runs |
| `0x0D9866` | u16 | 63 | same | [906C] >= **it** | `0x05FFEE` starter_switch_held_flag |
| `0x0D9868` | u16 | 0 | same | [9078] >= **it**<br>[9074] = **it** | `0x060044` starter_second_output |
| `0x0D986A` | u16 | 375 | same | [9076] >= **it** | `0x060044` starter_second_output |
| `0x0D9A3C` | u16 | 250 | same | [67EC] >= **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A3E` | u16 | 625 | same | [9090] >= **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A40` | f32 | 4 | same | **it** > [65FC] | `0x060392` rev_output_smoothing_pick |
| `0x0D9A44` | f32 | 1000 | same | **it** > [6624] | `0x060392` rev_output_smoothing_pick |
| `0x0D9A48` | f32 | 65535 | same | **it** > [7FBC] | `0x060392` rev_output_smoothing_pick |
| `0x0D9A4C` | f32 | 1 | same | [9080] = **it** | `0x060308` rev_output_reset |
| `0x0D9A50` | f32 | 0.125 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A54` | f32 | 1 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A58` | f32 | 0.05 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A5C` | f32 | 0.005 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9A60` | f32 | 1 | same | [9080] = **it** | `0x060392` rev_output_smoothing_pick |
| `0x0D9AC4` | u8 | 0 | same | **it** >= 1<br>**it** > 4<br>**it** = 1 | `0x06114E` cruise_blend_weight_step |
| `0x0D9AC6` | u16 | 400 | same | [90AE] >= **it** | `0x060AC4` tgv_first_position |
| `0x0D9AC8` | u16 | 49 | same | [90AE] >= **it** | `0x060AC4` tgv_first_position |
| `0x0D9ACA` | u16 | 575 | same | [90AC] >= **it** | `0x060AC4` tgv_first_position |
| `0x0D9ACC` | u16 | 13 | same | [90AC] >= **it** | `0x060C04` tgv_command_from_cruise |
| `0x0D9ACE` | u16 | 100 | same | [90B6] > **it** | `0x060C04` tgv_command_from_cruise |
| `0x0D9AD0` | u16 | 25 | same | [90AE] >= **it**<br>[9106] >= **it**<br>[90AC] >= **it** | `0x0611EC` cruise_permit_90C3 |
| `0x0D9AD2` | u16 | 1 | same | [90B8] >= **it** | `0x0606A6` tgv_slow_timers |
| `0x0D9AD4` | u16 | 375 | same | [90B0] = **it** | `0x060E50` cruise_edge_timer_90B0 |
| `0x0D9AD6` | u16 | 250 | same | [90B0] = **it** | `0x060E50` cruise_edge_timer_90B0 |
| `0x0D9AD8` | u16 | 250 | same | [90B2] >= **it** | `0x0610E6` cruise_arm_90C4 |
| `0x0D9ADA` | u16 | 375 | same | [90B4] >= **it** | `0x0610E6` cruise_arm_90C4 |
| `0x0D9ADC` | u16 | 25 | same | [90AC] >= **it** | `0x061294` tgv_key_off_sequence |
| `0x0D9AE0` | f32 | 4.2 | same | 100 > ([9094] * [9098]) or **it** | `0x06089C` tgv_motor_duty_out |
| `0x0D9AE4` | f32 | 36 | same | [6468] > ([21BC] - **it**)<br>[646C] > ([21C4] - **it**) | `0x060912` tgv_at_stop_flags |
| `0x0D9AE8` | f32 | 35 | same | [6468] > ([21BC] - **it**)<br>[646C] > ([21C4] - **it**) | `0x060912` tgv_at_stop_flags |
| `0x0D9AEC` | f32 | -10 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C]<br>returns ([21B4] + **it**) | `0x060912` tgv_at_stop_flags |
| `0x0D9AF0` | f32 | -5 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C] | `0x060912` tgv_at_stop_flags |
| `0x0D9AF4` | f32 | 1 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C] | `0x0609DA` tgv_near_closed_flag |
| `0x0D9AF8` | f32 | 2 | same | ([21AC] + **it**) > [6468]<br>([21B4] + **it**) > [646C] | `0x0609DA` tgv_near_closed_flag |
| `0x0D9AFC` | f32 | 12.5 | same | [9094] = **it** | `0x060AC4` tgv_first_position |
| `0x0D9B00` | f32 | 35 | same | [9094] = 15 or **it** or 15<br>[9094] = **it** | `0x060AC4` tgv_first_position<br>`0x060C04` tgv_command_from_cruise |
| `0x0D9B04` | f32 | 15 | same | [9094] = 15 or 35 or **it**<br>[9094] = **it** | `0x060AC4` tgv_first_position<br>`0x060C04` tgv_command_from_cruise |
| `0x0D9B08` | f32 | 15 | same | [9094] = **it** or 35 or 15<br>[9094] = **it** | `0x060AC4` tgv_first_position<br>`0x060C04` tgv_command_from_cruise |
| `0x0D9B0C` | f32 | 15 | same | [9094] = **it** | `0x060AC4` tgv_first_position |
| `0x0D9B10` | f32 | 2900 | same | **it** > [90E8] | `0x060C04` tgv_command_from_cruise |
| `0x0D9B14` | f32 | 3000 | same | **it** > [90E8] | `0x060C04` tgv_command_from_cruise |
| `0x0D9B18` | f32 | 12.5 | same | [9094] = **it** or [90CC] | `0x060C04` tgv_command_from_cruise |
| `0x0D9B1C` | f32 | 6.25 | same | **it** > [90A0] | `0x0611EC` cruise_permit_90C3 |
| `0x0D9B20` | f32 | 12.5 | same | [9094] = **it** | `0x0613C0` tgv_fault_park |
| `0x0D9B24` | f32 | -40 | same | **it** > [90E0] | `0x061468` tgv_start_open_wanted |
| `0x0D9B28` | f32 | 120 | same | **it** > [90E0] | `0x061468` tgv_start_open_wanted |
| `0x0D9B2C` | f32 | 4 | same | **it** > [90EC] | `0x0610E6` cruise_arm_90C4 |
| `0x0D9B30` | f32 | -40 | same | **it** > [90E0] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B34` | f32 | 45 | same | **it** > [90F0] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B38` | f32 | 50 | same | **it** > [90F0] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B3C` | f32 | 1 | same | ([90FC] + **it**) > [90E4] | `0x060ECC` cruise_condition_dwell |
| `0x0D9B40` | f32 | 0.008 | same | [90A8] = limit(([90A8] + **it**), 0 to 1)<br>returns limit(([90A8] + **it**), 0 to 1) | `0x06114E` cruise_blend_weight_step |
| `0x0D9B44` | f32 | 0.008 | same | ([90A8] - **it**)<br>limit(([90A8] + 0.008) or ([90A8] - **it**), 0 to 1) | `0x06114E` cruise_blend_weight_step |
| `0x0D9B48` | f32 | 100 | same | near(max(([36D0] + ((([9100] / 1000) / 3600) * 64)), **it**), 0, +-0.01) = 0<br>[90A0] = min(((([36C8] + (1 + 1)) / (1 + 1)) / max(([36D0] + ((([9100] / 1000) / 3600) * 64)), **it**)), 100)<br>returns min(((([36C8] + (1 + 1)) / (1 + 1)) / max(([36D0] + ((([9100] / 1000) / 3600) * 64)), **it**)), 100) | `0x060608` tgv_moves_per_km |
| `0x0D9B4C` | f32 | -40 | same | **it** > [217C] | `0x061294` tgv_key_off_sequence |
| `0x0D9B50` | f32 | 25.1 | same | [9094] = **it** | `0x061294` tgv_key_off_sequence |
| `0x0D9E5C` | u8 | 0 | same | **it** = 0 | `0x061FEA` cam_duty_select |
| `0x0D9E5D` | u8 | 1 | same | **it** = 1 | `0x0623FE` cam_feedback_terms |
| `0x0D9E5E` | u8 | 0 | same | **it** = 1<br>**it** = 2 | `0x06291E` cam_target_runner |
| `0x0D9E5F` | u8 | 0 | same | [927B] >= **it** | `0x06297E` cam_gate_9258 |
| `0x0D9E60` | u8 | 0 | same | **it** = 0 | `0x062F08` cam_hold_duty_learn |
| `0x0D9E61` | u8 | 0 | same | **it** = 0 | `0x063150` |
| `0x0D9E62` | u8 | 0 | same | **it** = 0 | `0x0633F8` cam_valve_gain_correct |
| `0x0D9E63` | u8 | 0 | same | **it** = 1 | `0x061F02` |
| `0x0D9E64` | u16 | 125 | same | [67EC] >= **it** | `0x061522` cam_enable_state |
| `0x0D9E66` | u16 | 1250 | same | [67EC] >= **it** | `0x062C42` cam_target_from_maps |
| `0x0D9E68` | u16 | 63 | same | [92A8] > **it** | `0x062F08` cam_hold_duty_learn |
| `0x0D9E6A` | u16 | 438 | same | [9132] >= **it** | `0x061652` cam_duty_window_latch |
| `0x0D9E6C` | u16 | 1250 | same | [67EC] >= **it** | `0x061522` cam_enable_state |
| `0x0D9E6E` | u16 | 10 | same | [9130] >= **it** | `0x061522` cam_enable_state |
| `0x0D9E70` | u16 | 63 | same | [91B8] > **it** | `0x061DA0` |
| `0x0D9E72` | u16 | 63 | same | [91BA] > **it** | `0x061E70` |
| `0x0D9E74` | u16 | 63 | same | [91D4] >= **it** | `0x061FEA` cam_duty_select |
| `0x0D9E78` | f32 | 0 | same | **it** > [6350] | `0x0616F0` |
| `0x0D9E7C` | f32 | 5 | same | **it** > [6350] | `0x0616F0` |
| `0x0D9E80` | f32 | 110 | same | **it** > [6350] | `0x0616F0` |
| `0x0D9E84` | f32 | 115 | same | **it** > [6350] | `0x0616F0` |
| `0x0D9E88` | f32 | 200 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9E8C` | f32 | 300 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9E90` | f32 | 8500 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9E94` | f32 | 8600 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9E98` | f32 | 0 | same | [91C4] = **it**<br>[91C8] = **it** | `0x061FEA` cam_duty_select |
| `0x0D9E9C` | f32 | 90 | same | **it** > [6364] | `0x0623FE` cam_feedback_terms |
| `0x0D9EA0` | f32 | 500 | same | [6624] > **it**<br>[6624] > (**it** - 50) | `0x06273A` cam_feedback_conditions |
| `0x0D9EA4` | f32 | 50 | same | [6624] > (500 - **it**) | `0x06273A` cam_feedback_conditions |
| `0x0D9EA8` | f32 | 2 | same | [924C] > **it** | `0x06273A` cam_feedback_conditions |
| `0x0D9EAC` | f32 | 3 | same | [924C] > **it** | `0x06273A` cam_feedback_conditions |
| `0x0D9EB0` | f32 | 3000 | same | **it** > [6624]<br>(**it** - 0) > [6624] | `0x06273A` cam_feedback_conditions |
| `0x0D9EB4` | f32 | 0 | same | (3000 - **it**) > [6624] | `0x06273A` cam_feedback_conditions |
| `0x0D9EB8` | f32 | 0.5 | same | \|[9184] - 0\| > **it**<br>\|[9188] - 0\| > **it** | `0x0623FE` cam_feedback_terms |
| `0x0D9EBC` | f32 | 0.5 | same | \|[919C] - 0\| > **it**<br>\|[91A0] - 0\| > **it** | `0x0623FE` cam_feedback_terms |
| `0x0D9EC0` | f32 | 4 | same | **it** > [65FC] | `0x0623FE` cam_feedback_terms |
| `0x0D9EC4` | f32 | 1 | same | [91E0] = (([91E8] + [91F0]) * **it**)<br>[91E4] = (([91EC] + [91F4]) * **it**) | `0x0623FE` cam_feedback_terms |
| `0x0D9EC8` | f32 | 0 | same | [9244] = **it**<br>[9248] = 0 or **it** | `0x06291E` cam_target_runner |
| `0x0D9ECC` | f32 | 0 | same | [9248] = **it** or 0 | `0x06291E` cam_target_runner |
| `0x0D9ED0` | f32 | 1 | same | [9250] = (0 + [9244] * **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9ED4` | f32 | 0 | same | [9250] = (**it** + [9244] * 1) | `0x062BB8` cam_target_lag_stage |
| `0x0D9ED8` | f32 | 1 | same | [9254] = (0 + [9248] * **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EDC` | f32 | 0 | same | [9254] = (**it** + [9248] * 1) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EE0` | f32 | 1 | same | [9230] = smooth([9250], [9230], **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EE4` | f32 | 1 | same | [9234] = smooth([9254], [9234], **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EE8` | f32 | 0.96875 | same | [9238] = smooth([9230], [9238], **it**)<br>[923C] = smooth([9234], [923C], **it**)<br>returns smooth([9234], [923C], **it**) | `0x062BB8` cam_target_lag_stage |
| `0x0D9EEC` | f32 | 119 | same | **it** > [925C] | `0x062C42` cam_target_from_maps |
| `0x0D9EF0` | f32 | 4 | same | **it** > [65FC] | `0x062C42` cam_target_from_maps |
| `0x0D9EF4` | f32 | 8000 | same | **it** > [6624] | `0x062C42` cam_target_from_maps |
| `0x0D9EF8` | f32 | 8200 | same | **it** > [6624] | `0x062C42` cam_target_from_maps |
| `0x0D9EFC` | f32 | 300 | same | **it** > [65FC] | `0x062C42` cam_target_from_maps |
| `0x0D9F00` | f32 | 0 | same | [9248] = **it** | `0x062C42` cam_target_from_maps |
| `0x0D9F04` | f32 | 0 | same | [9240] = **it** | `0x062C42` cam_target_from_maps |
| `0x0D9F08` | f32 | 0 | same | [924C] = (**it** + [9240] * [9260]) | `0x062C42` cam_target_from_maps |
| `0x0D9F0C` | f32 | 0 | same | **it** > [65FC] | `0x06297E` cam_gate_9258 |
| `0x0D9F10` | f32 | 0 | same | **it** > [65FC] | `0x06297E` cam_gate_9258 |
| `0x0D9F14` | f32 | 100 | same | **it** > [64D8] | `0x06297E` cam_gate_9258 |
| `0x0D9F18` | f32 | 10000 | same | **it** > [6624] | `0x06297E` cam_gate_9258 |
| `0x0D9F1C` | f32 | -10 | same | [65FC] > **it** | `0x062A46` cam_gate_9259 |
| `0x0D9F20` | f32 | 40 | same | **it** > ([3654] - [8E38]) | `0x062A8E` cam_gate_925A |
| `0x0D9F24` | f32 | 3 | same | [9230] > **it**<br>[9234] > **it** | `0x062F08` cam_hold_duty_learn |
| `0x0D9F28` | f32 | 2 | same | **it** > \|[9230] - [9298]\|<br>**it** > \|[9234] - [929C]\| | `0x062F08` cam_hold_duty_learn |
| `0x0D9F2C` | f32 | 2 | same | **it** > \|[9164] - [92A0]\|<br>**it** > \|[9168] - [92A4]\| | `0x062F08` cam_hold_duty_learn |
| `0x0D9F30` | f32 | 0.1 | same | \|[9288] - [91C4]\| > **it**<br>\|[928C] - [91C8]\| > **it** | `0x062F08` cam_hold_duty_learn |
| `0x0D9F34` | f32 | 0.01171 | same | [9280] = limit(smooth(([9280] + [91E0]), [9280], **it**), 24.4 to 52.8)<br>[9284] = limit(smooth(([9284] + [91E4]), [9284], **it**), 24.4 to 52.8)<br>returns limit(smooth(([9284] + [91E4]), [9284], **it**), 24.4 to 52.8) | `0x062F08` cam_hold_duty_learn |
| `0x0D9F38` | f32 | 24.4 | same | [9280] = limit(smooth(([9280] + [91E0]), [9280], 0.01171), **it** to 52.8)<br>[9284] = limit(smooth(([9284] + [91E4]), [9284], 0.01171), **it** to 52.8)<br>returns limit(smooth(([9284] + [91E4]), [9284], 0.01171), **it** to 52.8) | `0x062F08` cam_hold_duty_learn |
| `0x0D9F3C` | f32 | 52.8 | same | [9280] = limit(smooth(([9280] + [91E0]), [9280], 0.01171), 24.4 to **it**)<br>[9284] = limit(smooth(([9284] + [91E4]), [9284], 0.01171), 24.4 to **it**)<br>returns limit(smooth(([9284] + [91E4]), [9284], 0.01171), 24.4 to **it**) | `0x062F08` cam_hold_duty_learn |
| `0x0D9F40` | f32 | 40 | same | [9280] = **it**<br>[9284] = **it**<br>[9288] = **it** | `0x062EEC` cam_hold_duty_start |
| `0x0D9F44` | f32 | -5 | same | **it** > [9184]<br>**it** > [9188] | `0x063150`<br>`0x0631FC` |
| `0x0D9F48` | f32 | 5 | same | [9184] > **it**<br>[9188] > **it** | `0x063150`<br>`0x0631FC` |
| `0x0D9F4C` | f32 | -5 | same | **it** > [92BC]<br>**it** > [92C0] | `0x063150`<br>`0x0631FC` |
| `0x0D9F50` | f32 | 5 | same | [92BC] > **it**<br>[92C0] > **it** | `0x063150`<br>`0x0631FC` |
| `0x0D9F54` | f32 | 1.25 | same | [92B4] = ([92BC] * **it**) or ([92BC] * **it** or 1.5) | `0x063150` |
| `0x0D9F58` | f32 | 1.25 | same | [92B8] = ([92C0] * **it**) or ([92C0] * **it** or 1.5) | `0x0631FC` |
| `0x0D9F5C` | f32 | 1.5 | same | [92B4] = ([92BC] * 1.25) or ([92BC] * 1.25 or **it**) | `0x063150` |
| `0x0D9F60` | f32 | 1.5 | same | [92B8] = ([92C0] * 1.25) or ([92C0] * 1.25 or **it**) | `0x0631FC` |
| `0x0D9F64` | f32 | 1 | same | [92AC] = ((([92B4] * [92D0]) * [92D4]) * **it**) | `0x063150` |
| `0x0D9F68` | f32 | 1 | same | [92B0] = ((([92B8] * [92D0]) * [92D4]) * **it**) | `0x0631FC` |
| `0x0D9F6C` | f32 | 0.6 | same | [92C4] = limit(smooth([9184], [92C4], **it**), 0 to [9184]) | `0x0632A8` |
| `0x0D9F70` | f32 | 0.6 | same | [92C8] = limit(smooth([9188], [92C8], **it**), 0 to [9188]) | `0x063312` |
| `0x0D9F74` | f32 | 0 | same | [92F8] > **it**<br>[92FC] > **it** | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F78` | f32 | 0 | same | **it** > [92F8]<br>**it** > [92FC] | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F7C` | f32 | 16 | same | [92E0] = limit(1, 0 to **it**)<br>[92E4] = limit(1, 0 to **it**)<br>returns limit(1, 0 to **it**) | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F80` | f32 | 0 | same | [92E0] = limit(1, **it** to 16)<br>[92E4] = limit(1, **it** to 16)<br>returns limit(1, **it** to 16) | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F84` | f32 | 1 | same | [92E8] = (table 0AF808 * **it**) or table 0AF808<br>[92EC] = (table 0AF7F4 * **it**) or table 0AF7F4 | `0x0633F8` cam_valve_gain_correct |
| `0x0D9F88` | f32 | 0.35 | same | [92F0] = smooth([643C], [92F0], **it**)<br>[92F4] = smooth([6448], [92F4], **it**)<br>returns smooth([6448], [92F4], **it**) | `0x0634F2` |
| `0x0D9F8C` | f32 | 0 | same | [9300] = ([9308] + **it**)<br>[9304] = ([930C] + **it**) | `0x063550` cam_valve_expected_current |
| `0x0D9F90` | f32 | 56 | same | [91C4] > **it**<br>[91C8] > **it** | `0x061652` cam_duty_window_latch |
| `0x0D9F94` | f32 | 18 | same | **it** > [91C4]<br>**it** > [91C8] | `0x061652` cam_duty_window_latch |
| `0x0D9F98` | f32 | 500 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9F9C` | f32 | 600 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9FA0` | f32 | 1100 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9FA4` | f32 | 1200 | same | **it** > [6624] | `0x0616F0` |
| `0x0D9FA8` | f32 | 50 | same | [6350] > **it**<br>**it** > [6350] | `0x061522` cam_enable_state<br>`0x061626` |
| `0x0D9FAC` | f32 | 100 | same | [6350] > **it** | `0x061522` cam_enable_state |
| `0x0D9FB0` | f32 | 2 | same | **it** > [65FC] | `0x061522` cam_enable_state |
| `0x0D9FB4` | f32 | 8000 | same | **it** > [6624] | `0x0618A8` |
| `0x0D9FB8` | f32 | 150 | same | a cell = limit(([44D4] + ?), 0 to **it**) or limit(?, 0 to **it**) | `0x0618A8` |
| `0x0D9FBC` | f32 | 0.5 | same | a cell = smooth(?, ?, **it**) | `0x0618A8` |
| `0x0D9FC0` | f32 | 0.9375 | same | a cell = smooth(?, ?, **it**) or smooth(?, ?, **it** or 0.9375) | `0x0618A8` |
| `0x0D9FC4` | f32 | 0.9375 | same | a cell = smooth(?, ?, 0.9375) or smooth(?, ?, 0.9375 or **it**) | `0x0618A8` |
| `0x0D9FC8` | f32 | -20 | same | a cell = limit((? - ?), **it** to 20)<br>returns limit((? - ?), **it** to 20) | `0x0618A8` |
| `0x0D9FCC` | f32 | 20 | same | a cell = limit((? - ?), -20 to **it**)<br>returns limit((? - ?), -20 to **it**) | `0x0618A8` |
| `0x0D9FD0` | f32 | 0.9375 | same | a cell = smooth(?, ?, **it**)<br>returns smooth(?, ?, **it**) | `0x061968` |
| `0x0D9FD4` | f32 | 0.9375 | same | a cell = smooth(?, ?, **it**)<br>returns smooth(?, ?, **it**) | `0x0619E0` cam_error_from_target |
| `0x0D9FD8` | f32 | 1100 | same | **it** > [6624] | `0x061F3C` |
| `0x0D9FDC` | f32 | 1200 | same | **it** > [6624] | `0x061F3C` |
| `0x0D9FE0` | f32 | 50 | same | **it** > [914C]<br>**it** > [9150] | `0x061C20` |
| `0x0D9FE4` | f32 | -0.2 | same | ([9154] - [36D8]) > **it**<br>([9158] - [36E0]) > **it** | `0x061C20` |
| `0x0D9FE8` | f32 | 0.2 | same | **it** > ([9154] - [36D8])<br>**it** > ([9158] - [36E0]) | `0x061C20` |
| `0x0D9FEC` | f32 | 0 | same | [36D8] = limit(smooth([9154], [36D8], 0.1875), **it** to 50)<br>[36E0] = limit(smooth([9158], [36E0], 0.1875), **it** to 50) | `0x061C20` |
| `0x0D9FF0` | f32 | 50 | same | [36D8] = limit(smooth([9154], [36D8], 0.1875), 0 to **it**)<br>[36E0] = limit(smooth([9158], [36E0], 0.1875), 0 to **it**) | `0x061C20` |
| `0x0D9FF4` | f32 | 0.1875 | same | [36D8] = limit(smooth([9154], [36D8], **it**), 0 to 50)<br>[36E0] = limit(smooth([9158], [36E0], **it**), 0 to 50) | `0x061C20` |
| `0x0D9FF8` | f32 | 0.1875 | same | smooth([9154], [36D8], **it**)<br>smooth([9158], [36E0], **it**) | `0x061C20` |
| `0x0D9FFC` | f32 | 30 | same | [36D8] = **it** | `0x061B3C` |
| `0x0DA000` | f32 | 30 | same | [36E0] = **it** | `0x061B3C` |
| `0x0DA004` | f32 | 1 | same | \|[915C] - 0\| > **it**<br>\|[9160] - 0\| > **it** | `0x061DA0` |
| `0x0DA008` | f32 | -0.5 | same | ([9154] - [36D8]) > **it**<br>([9158] - [36E0]) > **it** | `0x061E70` |
| `0x0DA00C` | f32 | 0.5 | same | **it** > ([9154] - [36D8])<br>**it** > ([9158] - [36E0]) | `0x061E70` |
| `0x0DA010` | f32 | 9.36 | same | [91C4] = **it**<br>[91C8] = **it**<br>[91C4] = limit((([9288] + [91E0]) + [92AC]), **it** to 99.998) | `0x061FD4`<br>`0x061FEA` cam_duty_select |
| `0x0DA014` | f32 | 99.998 | same | [91C4] = limit((([9288] + [91E0]) + [92AC]), 9.36 to **it**)<br>[91C8] = limit((([928C] + [91E4]) + [92B0]), 9.36 to **it**)<br>[91C4] = limit(9.36, 9.36 to **it**) | `0x061FEA` cam_duty_select |

## Cells in the list

| Cell | Project name |
|---|---|
| `[217C]` | coolant_at_wake |
| `[21AC]` | tumble_valve_closed_end_1 |
| `[21B4]` |  |
| `[21BC]` | tumble_valve_open_end_1 |
| `[21C4]` |  |
| `[2200]` | pressure_ref_2200 |
| `[2270]` | outside_air_estimate_cell |
| `[3654]` | coolant_at_engine_stop |
| `[365C]` | air_pump_time_1 |
| `[3664]` |  |
| `[3674]` | wake_timer_seconds |
| `[3694]` | wake_timer_count |
| `[36C2]` |  |
| `[36C6]` | starter_tries_left |
| `[36C8]` | tgv_move_count_kept |
| `[36D0]` | tgv_km_kept |
| `[36D8]` |  |
| `[36E0]` |  |
| `[4130]` | battery_voltage |
| `[44D4]` | cam_angle_0 |
| `[5E74]` |  |
| `[5EC4]` | rx514_temperature |
| `[620C]` | manifold_pressure |
| `[6350]` | coolant_temp |
| `[6364]` | intake_air_temp |
| `[63C4]` | mass_airflow_gps |
| `[63F8]` | engine_load |
| `[643C]` | avcs_valve_1_current |
| `[6448]` |  |
| `[6468]` |  |
| `[646C]` |  |
| `[64D8]` | accel_pedal |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[67EC]` | passes_since_crank_67EC |
| `[682C]` | coldest_temp_since_start_cell |
| `[68D0]` | sai_expected_rise_on_68D0 |
| `[68E4]` | sai_expected_rise_68E4 |
| `[7C9A]` | overrun_cut_tier |
| `[7D68]` | fn_03CD4A_out |
| `[7FBC]` | integ_7FBC |
| `[8570]` |  |
| `[8584]` |  |
| `[85D4]` | accel_released_count_85D4 |
| `[85D6]` |  |
| `[85E4]` | requested_torque_after_ramps |
| `[86E8]` |  |
| `[86EC]` |  |
| `[86F0]` |  |
| `[86F4]` |  |
| `[86F8]` |  |
| `[86FC]` |  |
| `[8700]` |  |
| `[8704]` |  |
| `[87A0]` | idle_air_demand_clamped |
| `[87A8]` | idle_air_by_pedal_87A8 |
| `[87D0]` |  |
| `[8DA0]` | knock_cal_copy_end |
| `[8DA4]` |  |
| `[8DA8]` | pedal_window_high |
| `[8DAA]` |  |
| `[8DAC]` | pedal_window_low |
| `[8DAE]` |  |
| `[8DB0]` | knock_range_lo |
| `[8DB1]` |  |
| `[8DB2]` |  |
| `[8DB3]` |  |
| `[8DB4]` | knock_range_hi |
| `[8DB5]` |  |
| `[8DB6]` |  |
| `[8DB7]` |  |
| `[8DB8]` |  |
| `[8DBA]` |  |
| `[8DBC]` |  |
| `[8DBE]` |  |
| `[8DC0]` |  |
| `[8DC1]` |  |
| `[8DC2]` |  |
| `[8DC3]` |  |
| `[8DC4]` |  |
| `[8DC5]` |  |
| `[8DC6]` |  |
| `[8DC7]` |  |
| `[8DC8]` |  |
| `[8DC9]` |  |
| `[8DCA]` |  |
| `[8DCB]` |  |
| `[8DCC]` |  |
| `[8DCD]` |  |
| `[8DCE]` |  |
| `[8DCF]` |  |
| `[8DD0]` |  |
| `[8DD4]` |  |
| `[8DD8]` |  |
| `[8DDC]` |  |
| `[8E00]` |  |
| `[8E02]` | fan_coasting_delay |
| `[8E04]` |  |
| `[8E08]` |  |
| `[8E0D]` |  |
| `[8E20]` |  |
| `[8E22]` |  |
| `[8E24]` |  |
| `[8E26]` |  |
| `[8E28]` |  |
| `[8E2A]` |  |
| `[8E38]` | sai_coolant_at_start |
| `[8E40]` |  |
| `[8E56]` |  |
| `[8E6C]` |  |
| `[8E70]` |  |
| `[8E74]` |  |
| `[8E76]` |  |
| `[8E82]` |  |
| `[8E84]` |  |
| `[8E86]` |  |
| `[8E9C]` |  |
| `[8EA0]` |  |
| `[8EEE]` |  |
| `[8EFE]` |  |
| `[8F0B]` |  |
| `[9060]` |  |
| `[9062]` |  |
| `[9064]` |  |
| `[906A]` |  |
| `[906C]` |  |
| `[906E]` |  |
| `[9074]` |  |
| `[9076]` |  |
| `[9078]` |  |
| `[9080]` | rev_output_smoothing |
| `[9090]` |  |
| `[9094]` | tgv_motor_duty |
| `[9098]` |  |
| `[90A0]` | tgv_cycles_per_km |
| `[90A8]` | cruise_blend_weight_90A8 |
| `[90AC]` |  |
| `[90AE]` |  |
| `[90B0]` | cruise_edge_timer_90B0 |
| `[90B2]` | cruise_dwell_90B2 |
| `[90B4]` | cruise_lockout_90B4 |
| `[90B6]` |  |
| `[90B8]` |  |
| `[90CC]` |  |
| `[90E0]` | cruise_decision_coolant |
| `[90E4]` |  |
| `[90E8]` |  |
| `[90EC]` |  |
| `[90F0]` |  |
| `[90FC]` |  |
| `[9100]` | tgv_km_remainder |
| `[9106]` |  |
| `[9108]` |  |
| `[9130]` |  |
| `[9132]` | cam_duty_window_count |
| `[914C]` |  |
| `[9150]` |  |
| `[9154]` | cam_angle_lagged_ch0_f32 |
| `[9158]` | cam_angle_lagged_ch1_f32 |
| `[915C]` |  |
| `[9160]` |  |
| `[9164]` | cam_position_ch0_f32 |
| `[9168]` | cam_position_ch1_f32 |
| `[9184]` |  |
| `[9188]` |  |
| `[919C]` |  |
| `[91A0]` |  |
| `[91B8]` |  |
| `[91BA]` |  |
| `[91C4]` | cam_duty_ch0_f32 |
| `[91C8]` | cam_duty_ch1_f32 |
| `[91D4]` |  |
| `[91D9]` |  |
| `[91E0]` | cam_error_part_0 |
| `[91E4]` |  |
| `[91E8]` |  |
| `[91EC]` |  |
| `[91F0]` |  |
| `[91F4]` |  |
| `[9230]` | cam_target_lagged_ch0_f32 |
| `[9234]` |  |
| `[9238]` |  |
| `[923C]` |  |
| `[9240]` | cam_target_raw |
| `[9244]` | cam_target_ch0_f32 |
| `[9248]` | cam_target_ch1_f32 |
| `[924C]` |  |
| `[9250]` |  |
| `[9254]` |  |
| `[925C]` |  |
| `[9260]` |  |
| `[927B]` |  |
| `[9280]` | cam_hold_duty_learned_0 |
| `[9284]` |  |
| `[9288]` | cam_hold_duty_ch0_f32 |
| `[928C]` | cam_hold_duty_ch1_f32 |
| `[9298]` |  |
| `[929C]` |  |
| `[92A0]` |  |
| `[92A4]` |  |
| `[92A8]` |  |
| `[92AC]` |  |
| `[92B0]` |  |
| `[92B4]` |  |
| `[92B8]` |  |
| `[92BC]` |  |
| `[92C0]` |  |
| `[92C4]` |  |
| `[92C8]` |  |
| `[92D0]` |  |
| `[92D4]` |  |
| `[92E0]` |  |
| `[92E4]` |  |
| `[92E8]` |  |
| `[92EC]` |  |
| `[92F0]` |  |
| `[92F4]` |  |
| `[92F8]` |  |
| `[92FC]` |  |
| `[9300]` |  |
| `[9304]` |  |
| `[9308]` |  |
| `[930C]` |  |
| `[BF90]` |  |
| `[BF91]` |  |
| `[BF92]` |  |
| `[BF93]` |  |
| `[BF94]` |  |
| `[BF95]` |  |
| `[BF96]` |  |
| `[BF97]` |  |
