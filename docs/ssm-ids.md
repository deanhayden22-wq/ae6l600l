# Standard logger ids of this ROM

Made by `scripts/trace/emu_ssm_ids.py --write` from the ROM code itself (corrections item 400). ROM 20.19c; same table in stock and 20.19e.

A standard id (`paramid = 0x0000NN`) costs **one byte** of the log request per id. A RAM float costs four. Where both exist, the id is cheaper but coarser.

**value = raw x step + offset**, in the unit of the RAM cell (pressures are in mmHg, so one step of 7.5 = 1 kPa). Two ids for one value = high byte and low byte: read the first with `databits = 16`.
Cell names are project labels: a lead, not proof. The cell, step and offset are measured.

## Numbers

| Id | RAM cell | Project label | Step | Offset |
|---|---|---|---|---|
| `0x000` | `[8F0B]` | scan_tool_setting_000 | raw byte | |
| `0x007` | `[AF73]` | scan_load | raw byte | |
| `0x008` | `[4144]` | coolant_temp_from_adc | 1 | -40 |
| `0x009` | `[76D4]` | afc_correction | 0.0078125 | 0 |
| `0x00A` | `[7878]` | afl_applied_factor | 0.0078125 | -1 |
| `0x00D` | `[620C]` | manifold_pressure | 7.50063 | 0 |
| `0x00E` | `[6624]` (high byte) | rpm | 0.25 | 0 |
| `0x00F` | `[6624]` (low byte) | rpm | 0.25 | 0 |
| `0x010` | `[6600]` | road_speed_message_with_rpm | 1 | 0 |
| `0x011` | `[7E90]` | timing_final_slot0 | 0.5 | -64 |
| `0x012` | `[4128]` | intake_air_temp_raw | 1 | -40 |
| `0x013` | `[63C4]` (high byte) | mass_airflow_gps | 0.01 | 0 |
| `0x014` | `[63C4]` (low byte) | mass_airflow_gps | 0.01 | 0 |
| `0x015` | `[62D4]` | throttle_plate_measured_P13 | 0.313725 | 0 |
| `0x018` | `[43FC]` (high byte) | rear_o2_volts_raw | 0.005 | 0 |
| `0x019` | `[43FC]` (low byte) | rear_o2_volts_raw | 0.005 | 0 |
| `0x01C` | `[4130]` | battery_voltage | 0.08 | 0 |
| `0x01D` | `[4042]` | maf_sensor_counts | 0.02 | 0 |
| `0x020` | `[7D84]` | injection_time_with_dead_time | 256 | 0 |
| `0x021` | `[7D88]` | injection_time_with_dead_time_slot_1 | 256 | 0 |
| `0x023` | `[689C]` | air_pump_pressure_base | 7.50063 | 0 |
| `0x024` | `[689C]` and `[620C]` | air_pump_pressure_base, manifold_pressure | 7.50063 | -960.081 |
| `0x028` | `[8260]` and `[828C]` | knock_advance_applied, flkc_correction_now | 0.5 | -64 |
| `0x029` | `[64D8]` | accel_pedal | 0.392157 | 0 |
| `0x02E` | `[6388]` | fuel_sender_volts_unfiltered | 0.02 | 0 |
| `0x030` | `[5C98]` | wastegate_duty_pct | 0.392 | 0 |
| `0x032` | `[69F0]` | vapour_valve_share | 0.0039216 | 0 |
| `0x033` | `[403A]` | adc_in_11_tumble_valve_1 | 0.02 | 0 |
| `0x034` | `[4046]` | adc_in_17_tumble_valve_2 | 0.02 | 0 |
| `0x03B` | `[8354]` | fuel_pump_duty_pct | 0.391389 | 0 |
| `0x03C` | `[9164]` | cam_position_ch0_f32 | 1 | -50 |
| `0x03D` | `[9168]` | cam_position_ch1_f32 | 1 | -50 |
| `0x03E` | `[91C4]` | cam_duty_ch0_f32 | 0.392157 | 0 |
| `0x03F` | `[91C8]` | cam_duty_ch1_f32 | 0.392157 | 0 |
| `0x040` | `[643C]` | avcs_valve_1_current | 0.032 | 0 |
| `0x041` | `[6448]` | cam_valve_2_current | 0.032 | 0 |
| `0x042` | `[40E0]` | front_o2_sensor_ma | 0.125 | -16 |
| `0x044` | `[40C8]` | front_o2_resistance_ohms | 1 | 0 |
| `0x046` | `[653C]` | front_o2_lambda_atm_comp | 0.0078125 | 0 |
| `0x060` | `[36BE]` | startup_reinit_request_word | raw byte | |
| `0x06F` | `[8F04]` | scan_tool_timing_retard | 1 | 0 |
| `0x070` | `[36BA]` | idle_offset_ac_off_kept | raw byte | |
| `0x071` | `[36BC]` | idle_offset_ac_on_kept | raw byte | |
| `0x083` | `[8F11]` | scan_tool_setting_083 | raw byte | |
| `0x089` | `[8F1D]` | stopped_test_enable_089 | raw byte | |
| `0x08A` | `[8F1E]` | stopped_test_enable_08A | raw byte | |
| `0x08B` | `[837C]` | anti_theft_area_837C | raw byte | |
| `0x0AB` | `[837D]` |  | raw byte | |
| `0x0CB` | `[340E]` |  | raw byte | |
| `0x0CE` | `[9FD1]` | misfire_count_cyl1_200 | raw byte | |
| `0x0CF` | `[9FD2]` | misfire_count_cyl2_200 | raw byte | |
| `0x0D0` | `[7904]` | rear_trim_to_cl_target | 0.00078125 | -0.05 |
| `0x0D1` | `[318C]` | ctl7904_centre_rec | 0.0078125 | -1 |
| `0x0D8` | `[9FD3]` | misfire_count_cyl3_200 | raw byte | |
| `0x0D9` | `[9FD4]` | misfire_count_cyl4_200 | raw byte | |
| `0x0E0` | `[8F0C]` |  | raw byte | |
| `0x0E1` | `[83AC]` | anti_theft_area_83AC | raw byte | |
| `0x0E2` | `[8F0E]` |  | raw byte | |
| `0x0E3` | `[8F0F]` |  | raw byte | |
| `0x0E4` | `[8F10]` |  | raw byte | |
| `0x0E5` | `[8378]` | anti_theft_area_8378 | raw byte | |
| `0x0E6` | `[8379]` |  | raw byte | |
| `0x0E7` | `[837A]` |  | raw byte | |
| `0x0E8` | `[36B8]` | clear_all_codes_request | raw byte | |
| `0x0F9` | `[3234]` | iam | 0.0625 | 0 |
| `0x0FA` | `[8D4C]` | servo_duty_percent | 0.78125 | -100 |
| `0x0FB` | `[6598]` | throttle_motor_supply_volts | 0.08 | 0 |
| `0x100` | `[4028]` | adc_in_02_throttle_sensor_2 | 0.02 | 0 |
| `0x101` | `[4024]` | adc_results_32 | 0.02 | 0 |
| `0x102` | `[4038]` | adc_in_10_pedal_sensor_2 | 0.02 | 0 |
| `0x103` | `[4036]` | adc_in_09_pedal_sensor_1 | 0.02 | 0 |
| `0x108` | `[4108]` | air_pump_pressure_mmhg | 7.50063 | 0 |
| `0x10A` | `[20CC]` | cruise_setpoint_A_rec | 1 | 0 |
| `0x10D` | `[5EC0]` | fuel_sender_ohms | 0.8 | 0 |
| `0x10E` | `[3140]` | odometer_2km | raw byte | |
| `0x10F` | `[3140]` | odometer_2km | raw byte | |
| `0x110` | `[250C]` | fault_map_kept | raw byte | |
| `0x111` | `[250E]` | fault_map_throttle_sensors | raw byte | |
| `0x112` | `[2510]` | fault_map_pedal_sensors | raw byte | |
| `0x133` | `[61CC]` | cruise_off_reason_switches | raw byte | |
| `0x134` | `[61CD]` | cruise_off_reason_driving | raw byte | |
| `0x135` | `[61CE]` | cruise_reason_other_units | raw byte | |
| `0x136` | `[61CF]` | cruise_reason_fault_bits | raw byte | |
| `0x137` | `[20D4]` | cruise_off_reason_newest | raw byte | |
| `0x138` | `[20D6]` | cruise_reason_kept_b_zero | raw byte | |
| `0x139` | `[20D8]` | cruise_reason_kept_c_zero | raw byte | |
| `0x13A` | `[20DA]` | cruise_main_refused_reasons | raw byte | |
| `0x13B` | `[B018]` | obd_session | raw byte | |
| `0x16A` | `[5DB6]` | sidrive_display_a_zero | raw byte | |
| `0x182` | `[68D8]` (high byte) | air_pump_mass_flow | 0.01 | 0 |
| `0x183` | `[68D8]` (low byte) | air_pump_mass_flow | 0.01 | 0 |
| `0x188` | `[8F1F]` | scan_tool_setting_188 | raw byte | |
| `0x18A` | `[8F22]` | ssm_18A_byte | raw byte | |
| `0x18B` | `[8F12]` | scan_tool_test_mode_key | raw byte | |
| `0x18C` | `[5D70]` | msg_zero_5D70 | 0.1 | -12.8 |
| `0x18D` | `[8F21]` | stopped_test_enable_18D | raw byte | |
| `0x18F` | `[8F20]` | scan_tool_setting_18F | raw byte | |
| `0x190` | `[8F23]` | injector_cut_test_bits | raw byte | |
| `0x191` | `[8F08]` | scan_tool_fuel_percent | raw byte | |
| `0x192` | `[8F09]` | scan_tool_setting_192_unused | raw byte | |
| `0x194` | `[8F13]` | scan_tool_idle_target_25rpm | raw byte | |
| `0x198` | `[8E94]` | kline_speed_choice | raw byte | |
| `0x199` | `[828C]` | flkc_correction_now | 0.25 | -32 |
| `0x1B2` | `[840D]` |  | raw byte | |
| `0x1BA` | `[61D0]` | cruise_reason_gearbox | raw byte | |
| `0x1BB` | `[20DC]` | cruise_reason_kept_e_zero | raw byte | |
| `0x200` | `[69B0]` |  | raw byte | |
| `0x201` | `[69B0]` |  | raw byte | |
| `0x202` | `[69B0]` |  | raw byte | |
| `0x203` | `[69B0]` |  | raw byte | |
| `0x274` | `[8F14]` | scan_tool_setting_274_unused | raw byte | |
| `0x2A3` | `[8F15]` | cam_rest_reference_forget | raw byte | |
| `0x2B5` | `[8F16]` | ssm_2B5_timing_mode_byte | raw byte | |

## Switches: one id, up to eight bits

"inverted" = the bit is 0 when the cell is 1.

| Id | Bits |
|---|---|
| `0x061` | bit 0x22: `[65AD]` test_mode_connector_raw, bit 2: `[8F24]` ssm_18B_keepalive_flag, bit 3: `[68EE]` air_pump_rise_not_over_140, bit 6: `[65B1]` manual_gearbox_setting (inverted), bit 7: `[AE0F]` service_lamp_blink |
| `0x062` | bit 1: `[65C4]` ac_switch, bit 2: `[65AB]` power_steering_switch, bit 3: `[65A9]` ignition_switch_gated_copy, bit 4: `[65BA]` switch_fixed_0_65BA, bit 5: `[65CE]` switch_fixed_0_65CE, bit 6: `[85D7]` pedal_released_flag, bit 7: `[65AC]` neutral_switch_raw |
| `0x063` | bit 2: `[81BA]` knock_flag, bit 4: `[7913]` rear_sensor_rich_side, bit 6: `[65CF]` starter_switch, bit 7: `[65B3]` handle_strap_raw |
| `0x064` | bit 0: `[65C3]` ac_mid_pressure_switch, bit 2: `[65C9]` wiper_rx, bit 3: `[65C6]` lights_on_rx, bit 4: `[65C7]` blower_on_rx, bit 5: `[65C8]` rear_defogger_rx, bit 6: `[8F17]` scan_tool_status_bits |
| `0x065` | bit 0: `[65B5]` blowby_hose_contact, bit 4: `[8E0B]` fan_2_on, bit 5: `[8E0A]` fan_1_on, bit 7: `[5BE2]` ac_compressor_output |
| `0x066` | bit 5: `[90BB]` tgv_direction_open, bit 6: `[9094]` tgv_motor_duty, bit 7: `[6A54]` tank_vent_valve_output |
| `0x068` | bit 0: `[5F94]` rx_torque_down_bit, bit 1: `[5DDF]` torque_cap_not_able, bit 2: `[7D2E]` gearbox_cut_active, bit 3: `[8040]` gearbox_timing_request_on, bit 4: `[6A5C]` boost_over_1psi_output, bit 5: `[65B7]` switch_fixed_1_65B7 (inverted), bit 6: `[65B6]` switch_fixed_1_65B6 (inverted) |
| `0x069` | bit 5: `[5DD7]` cold_or_manual (inverted) |
| `0x06A` | bit 1: `[5DDC]` msg411_bit7_zero |
| `0x06E` | bit 7: `[5EDE]` rx514_light_driving_enable |
| `0x0D5` | bit 7: `[B019]` obd_access_passed |
| `0x0D6` | bit 0: `[5DBC]` tell_units_codes_stopped |
| `0x0D7` | bit 0: `[5FD6]` cancel_button_raw, bit 1: `[5FD7]` distance_button_held, bit 2: `[8E7F]` air_valve_1_open, bit 3: `[8E46]` sai_pump_on, bit 4: `[8E80]` air_valve_2_open, bit 5: `[B01A]` no_other_unit_heard, bit 6: `[5EBE]` body_unit_counter_stuck, bit 7: `[5EBC]` body_unit_lost |
| `0x120` | bit 0: `[7234]` vin_write_request, bit 1: `[7235]` vin_write_go, bit 2: `[5DBA]` msg_zero_cell, bit 3: `[6310]` throttle_not_yet_wide_open, bit 4: `[64F3]` pedal_not_yet_floored, bit 6: `[8CA8]` throttle_motor_supply_on |
| `0x121` | bit 0: `[5FC8]` cruise_main_ever_pressed, bit 1: `[5FC1]` cruise_main_raw, bit 3: `[5FC4]` brake_switch_raw, bit 4: `[5FC3]` cruise_resume_raw, bit 5: `[5FC2]` cruise_set_raw, bit 6: `[5FC5]` brake_contact_b_raw, bit 7: `[65D0]` clutch_switch |
| `0x193` | bit 7: `[7D4C]` scan_tool_injector_cut_on |
| `0x196` | bit 1: `[7E60]` output_F75E_bit1, bit 2: `[7E58]` leak_test_output_1_on, bit 5: `[65D4]` switch_fixed_0_65D4, bit 7: `[AD44]` engine_lamp_on |

## Is there an id for this cell?

The same list turned round: 171 RAM cells have an id. A cell that is not here needs its RAM address (item 1604).

| RAM cell | Project label | Ids |
|---|---|---|
| `[20CC]` | cruise_setpoint_A_rec | `0x10A`, step 1 |
| `[20D4]` | cruise_off_reason_newest | `0x137`, the byte itself |
| `[20D6]` | cruise_reason_kept_b_zero | `0x138`, the byte itself |
| `[20D8]` | cruise_reason_kept_c_zero | `0x139`, the byte itself |
| `[20DA]` | cruise_main_refused_reasons | `0x13A`, the byte itself |
| `[20DC]` | cruise_reason_kept_e_zero | `0x1BB`, the byte itself |
| `[250C]` | fault_map_kept | `0x110`, the byte itself |
| `[250E]` | fault_map_throttle_sensors | `0x111`, the byte itself |
| `[2510]` | fault_map_pedal_sensors | `0x112`, the byte itself |
| `[3140]` | odometer_2km | `0x10E`, part of it; `0x10F`, part of it |
| `[318C]` | ctl7904_centre_rec | `0x0D1`, step 0.007812 |
| `[3234]` | iam | `0x0F9`, step 0.0625 |
| `[340E]` |  | `0x0CB`, the byte itself |
| `[36B8]` | clear_all_codes_request | `0x0E8`, the byte itself |
| `[36BA]` | idle_offset_ac_off_kept | `0x070`, the byte itself |
| `[36BC]` | idle_offset_ac_on_kept | `0x071`, the byte itself |
| `[36BE]` | startup_reinit_request_word | `0x060`, part of it |
| `[4024]` | adc_results_32 | `0x101`, step 0.02 |
| `[4028]` | adc_in_02_throttle_sensor_2 | `0x100`, step 0.02 |
| `[4036]` | adc_in_09_pedal_sensor_1 | `0x103`, step 0.02 |
| `[4038]` | adc_in_10_pedal_sensor_2 | `0x102`, step 0.02 |
| `[403A]` | adc_in_11_tumble_valve_1 | `0x033`, step 0.02 |
| `[4042]` | maf_sensor_counts | `0x01D`, step 0.02 |
| `[4046]` | adc_in_17_tumble_valve_2 | `0x034`, step 0.02 |
| `[40C8]` | front_o2_resistance_ohms | `0x044`, step 1 |
| `[40E0]` | front_o2_sensor_ma | `0x042`, step 0.125 |
| `[4108]` | air_pump_pressure_mmhg | `0x108`, step 7.501 |
| `[4128]` | intake_air_temp_raw | `0x012`, step 1 |
| `[4130]` | battery_voltage | `0x01C`, step 0.08 |
| `[4144]` | coolant_temp_from_adc | `0x008`, step 1 |
| `[43FC]` | rear_o2_volts_raw | `0x018` high byte, step 0.005; `0x019` low byte, step 0.005 |
| `[5BE2]` | ac_compressor_output | `0x065` bit 7 |
| `[5C98]` | wastegate_duty_pct | `0x030`, step 0.392 |
| `[5D70]` | msg_zero_5D70 | `0x18C`, step 0.1 |
| `[5DB6]` | sidrive_display_a_zero | `0x16A`, the byte itself |
| `[5DBA]` | msg_zero_cell | `0x120` bit 2 |
| `[5DBC]` | tell_units_codes_stopped | `0x0D6` bit 0 |
| `[5DD7]` | cold_or_manual | `0x069` bit 5 (inverted) |
| `[5DDC]` | msg411_bit7_zero | `0x06A` bit 1 |
| `[5DDF]` | torque_cap_not_able | `0x068` bit 1 |
| `[5EBC]` | body_unit_lost | `0x0D7` bit 7 |
| `[5EBE]` | body_unit_counter_stuck | `0x0D7` bit 6 |
| `[5EC0]` | fuel_sender_ohms | `0x10D`, step 0.8 |
| `[5EDE]` | rx514_light_driving_enable | `0x06E` bit 7 |
| `[5F94]` | rx_torque_down_bit | `0x068` bit 0 |
| `[5FC1]` | cruise_main_raw | `0x121` bit 1 |
| `[5FC2]` | cruise_set_raw | `0x121` bit 5 |
| `[5FC3]` | cruise_resume_raw | `0x121` bit 4 |
| `[5FC4]` | brake_switch_raw | `0x121` bit 3 |
| `[5FC5]` | brake_contact_b_raw | `0x121` bit 6 |
| `[5FC8]` | cruise_main_ever_pressed | `0x121` bit 0 |
| `[5FD6]` | cancel_button_raw | `0x0D7` bit 0 |
| `[5FD7]` | distance_button_held | `0x0D7` bit 1 |
| `[61CC]` | cruise_off_reason_switches | `0x133`, the byte itself |
| `[61CD]` | cruise_off_reason_driving | `0x134`, the byte itself |
| `[61CE]` | cruise_reason_other_units | `0x135`, the byte itself |
| `[61CF]` | cruise_reason_fault_bits | `0x136`, the byte itself |
| `[61D0]` | cruise_reason_gearbox | `0x1BA`, the byte itself |
| `[620C]` | manifold_pressure | `0x00D`, step 7.501; `0x024` (made from several cells) |
| `[62D4]` | throttle_plate_measured_P13 | `0x015`, step 0.3137 |
| `[6310]` | throttle_not_yet_wide_open | `0x120` bit 3 |
| `[6388]` | fuel_sender_volts_unfiltered | `0x02E`, step 0.02 |
| `[63C4]` | mass_airflow_gps | `0x013` high byte, step 0.01; `0x014` low byte, step 0.01 |
| `[643C]` | avcs_valve_1_current | `0x040`, step 0.032 |
| `[6448]` | cam_valve_2_current | `0x041`, step 0.032 |
| `[64D8]` | accel_pedal | `0x029`, step 0.3922 |
| `[64F3]` | pedal_not_yet_floored | `0x120` bit 4 |
| `[653C]` | front_o2_lambda_atm_comp | `0x046`, step 0.007812 |
| `[6598]` | throttle_motor_supply_volts | `0x0FB`, step 0.08 |
| `[65A9]` | ignition_switch_gated_copy | `0x062` bit 3 |
| `[65AB]` | power_steering_switch | `0x062` bit 2 |
| `[65AC]` | neutral_switch_raw | `0x062` bit 7 |
| `[65AD]` | test_mode_connector_raw | `0x061` (several bits) |
| `[65B1]` | manual_gearbox_setting | `0x061` bit 6 (inverted) |
| `[65B3]` | handle_strap_raw | `0x063` bit 7 |
| `[65B5]` | blowby_hose_contact | `0x065` bit 0 |
| `[65B6]` | switch_fixed_1_65B6 | `0x068` bit 6 (inverted) |
| `[65B7]` | switch_fixed_1_65B7 | `0x068` bit 5 (inverted) |
| `[65BA]` | switch_fixed_0_65BA | `0x062` bit 4 |
| `[65C3]` | ac_mid_pressure_switch | `0x064` bit 0 |
| `[65C4]` | ac_switch | `0x062` bit 1 |
| `[65C6]` | lights_on_rx | `0x064` bit 3 |
| `[65C7]` | blower_on_rx | `0x064` bit 4 |
| `[65C8]` | rear_defogger_rx | `0x064` bit 5 |
| `[65C9]` | wiper_rx | `0x064` bit 2 |
| `[65CE]` | switch_fixed_0_65CE | `0x062` bit 5 |
| `[65CF]` | starter_switch | `0x063` bit 6 |
| `[65D0]` | clutch_switch | `0x121` bit 7 |
| `[65D4]` | switch_fixed_0_65D4 | `0x196` bit 5 |
| `[6600]` | road_speed_message_with_rpm | `0x010`, step 1 |
| `[6624]` | rpm | `0x00E` high byte, step 0.25; `0x00F` low byte, step 0.25 |
| `[689C]` | air_pump_pressure_base | `0x023`, step 7.501; `0x024` (made from several cells) |
| `[68D8]` | air_pump_mass_flow | `0x182` high byte, step 0.01; `0x183` low byte, step 0.01 |
| `[68EE]` | air_pump_rise_not_over_140 | `0x061` bit 3 |
| `[69B0]` |  | `0x200`, part of it; `0x201`, part of it; `0x202`, part of it; `0x203`, part of it |
| `[69F0]` | vapour_valve_share | `0x032`, step 0.003922 |
| `[6A54]` | tank_vent_valve_output | `0x066` bit 7 |
| `[6A5C]` | boost_over_1psi_output | `0x068` bit 4 |
| `[7234]` | vin_write_request | `0x120` bit 0 |
| `[7235]` | vin_write_go | `0x120` bit 1 |
| `[76D4]` | afc_correction | `0x009`, step 0.007812 |
| `[7878]` | afl_applied_factor | `0x00A`, step 0.007812 |
| `[7904]` | rear_trim_to_cl_target | `0x0D0`, step 0.0007812 |
| `[7913]` | rear_sensor_rich_side | `0x063` bit 4 |
| `[7D2E]` | gearbox_cut_active | `0x068` bit 2 |
| `[7D4C]` | scan_tool_injector_cut_on | `0x193` bit 7 |
| `[7D84]` | injection_time_with_dead_time | `0x020`, step 256 |
| `[7D88]` | injection_time_with_dead_time_slot_1 | `0x021`, step 256 |
| `[7E58]` | leak_test_output_1_on | `0x196` bit 2 |
| `[7E60]` | output_F75E_bit1 | `0x196` bit 1 |
| `[7E90]` | timing_final_slot0 | `0x011`, step 0.5 |
| `[8040]` | gearbox_timing_request_on | `0x068` bit 3 |
| `[81BA]` | knock_flag | `0x063` bit 2 |
| `[8260]` | knock_advance_applied | `0x028` (made from several cells) |
| `[828C]` | flkc_correction_now | `0x028` (made from several cells); `0x199`, step 0.25 |
| `[8354]` | fuel_pump_duty_pct | `0x03B`, step 0.3914 |
| `[8378]` | anti_theft_area_8378 | `0x0E5`, the byte itself |
| `[8379]` |  | `0x0E6`, the byte itself |
| `[837A]` |  | `0x0E7`, the byte itself |
| `[837C]` | anti_theft_area_837C | `0x08B`, the byte itself |
| `[837D]` |  | `0x0AB`, the byte itself |
| `[83AC]` | anti_theft_area_83AC | `0x0E1`, the byte itself |
| `[840D]` |  | `0x1B2`, the byte itself |
| `[85D7]` | pedal_released_flag | `0x062` bit 6 |
| `[8CA8]` | throttle_motor_supply_on | `0x120` bit 6 |
| `[8D4C]` | servo_duty_percent | `0x0FA`, step 0.7812 |
| `[8E0A]` | fan_1_on | `0x065` bit 5 |
| `[8E0B]` | fan_2_on | `0x065` bit 4 |
| `[8E46]` | sai_pump_on | `0x0D7` bit 3 |
| `[8E7F]` | air_valve_1_open | `0x0D7` bit 2 |
| `[8E80]` | air_valve_2_open | `0x0D7` bit 4 |
| `[8E94]` | kline_speed_choice | `0x198`, the byte itself |
| `[8F04]` | scan_tool_timing_retard | `0x06F`, step 1 |
| `[8F08]` | scan_tool_fuel_percent | `0x191`, the byte itself |
| `[8F09]` | scan_tool_setting_192_unused | `0x192`, the byte itself |
| `[8F0B]` | scan_tool_setting_000 | `0x000`, the byte itself |
| `[8F0C]` |  | `0x0E0`, part of it |
| `[8F0E]` |  | `0x0E2`, the byte itself |
| `[8F0F]` |  | `0x0E3`, the byte itself |
| `[8F10]` |  | `0x0E4`, the byte itself |
| `[8F11]` | scan_tool_setting_083 | `0x083`, the byte itself |
| `[8F12]` | scan_tool_test_mode_key | `0x18B`, the byte itself |
| `[8F13]` | scan_tool_idle_target_25rpm | `0x194`, the byte itself |
| `[8F14]` | scan_tool_setting_274_unused | `0x274`, the byte itself |
| `[8F15]` | cam_rest_reference_forget | `0x2A3`, the byte itself |
| `[8F16]` | ssm_2B5_timing_mode_byte | `0x2B5`, the byte itself |
| `[8F17]` | scan_tool_status_bits | `0x064` bit 6 |
| `[8F1D]` | stopped_test_enable_089 | `0x089`, the byte itself |
| `[8F1E]` | stopped_test_enable_08A | `0x08A`, the byte itself |
| `[8F1F]` | scan_tool_setting_188 | `0x188`, the byte itself |
| `[8F20]` | scan_tool_setting_18F | `0x18F`, the byte itself |
| `[8F21]` | stopped_test_enable_18D | `0x18D`, the byte itself |
| `[8F22]` | ssm_18A_byte | `0x18A`, the byte itself |
| `[8F23]` | injector_cut_test_bits | `0x190`, the byte itself |
| `[8F24]` | ssm_18B_keepalive_flag | `0x061` bit 2 |
| `[9094]` | tgv_motor_duty | `0x066` bit 6 |
| `[90BB]` | tgv_direction_open | `0x066` bit 5 |
| `[9164]` | cam_position_ch0_f32 | `0x03C`, step 1 |
| `[9168]` | cam_position_ch1_f32 | `0x03D`, step 1 |
| `[91C4]` | cam_duty_ch0_f32 | `0x03E`, step 0.3922 |
| `[91C8]` | cam_duty_ch1_f32 | `0x03F`, step 0.3922 |
| `[9FD1]` | misfire_count_cyl1_200 | `0x0CE`, the byte itself |
| `[9FD2]` | misfire_count_cyl2_200 | `0x0CF`, the byte itself |
| `[9FD3]` | misfire_count_cyl3_200 | `0x0D8`, the byte itself |
| `[9FD4]` | misfire_count_cyl4_200 | `0x0D9`, the byte itself |
| `[AD44]` | engine_lamp_on | `0x196` bit 7 |
| `[AE0F]` | service_lamp_blink | `0x061` bit 7 |
| `[AF73]` | scan_load | `0x007`, the byte itself |
| `[B018]` | obd_session | `0x13B`, the byte itself |
| `[B019]` | obd_access_passed | `0x0D5` bit 7 |
| `[B01A]` | no_other_unit_heard | `0x0D7` bit 5 |

## Channels of the car-log list that have an id

12 of the 67 channels in `docs/car-log-list.md`. The other 55 can only be read by RAM address.

| Group | Channel | RAM cell | Bytes by address | Ids |
|---|---|---|---|---|
| A | PumpDuty | `[8354]` | 4 | `0x03B`, step 0.3914 |
| D2 | Mis1 | `[9FD1]` | 1 | `0x0CE`, the byte itself |
| D2 | Mis2 | `[9FD2]` | 1 | `0x0CF`, the byte itself |
| D2 | Mis3 | `[9FD3]` | 1 | `0x0D8`, the byte itself |
| D2 | Mis4 | `[9FD4]` | 1 | `0x0D9`, the byte itself |
| H | MAPabs | `[620C]` | 4 | `0x00D`, step 7.501; `0x024` (made from several cells) |
| H | DutyOut | `[5C98]` | 4 | `0x030`, step 0.392 |
| I | BattV | `[4130]` | 4 | `0x01C`, step 0.08 |
| J | ACcomp | `[5BE2]` | 1 | `0x065` bit 7 |
| J | PumpDuty2 | `[8354]` | 4 | `0x03B`, step 0.3914 |
| J | BattV2 | `[4130]` | 4 | `0x01C`, step 0.08 |
| K | RearO2 | `[43FC]` | 4 | `0x018` high byte, step 0.005; `0x019` low byte, step 0.005 |

## Trouble codes, eight per id

This drive: `0x08E`, `0x08F`, `0x090`, `0x091`, `0x092`, `0x093`, `0x094`, `0x095`, `0x096`, `0x097`, `0x098`, `0x099`, `0x09A`, `0x09B`, `0x09C`, `0x09D`, `0x09E`, `0x09F`, `0x0A0`, `0x0A1`, `0x0A2`, `0x0A3`, `0x0A4`, `0x0A5`, `0x0A6`, `0x0A7`, `0x0A8`, `0x0A9`, `0x0AA`, `0x0AC`, `0x0AD`, `0x0F0`, `0x0F1`, `0x0F2`, `0x0F3`, `0x123`, `0x124`, `0x125`, `0x126`, `0x127`, `0x128`, `0x129`, `0x12A`, `0x150`, `0x151`, `0x152`, `0x153`, `0x154`, `0x160`, `0x161`, `0x162`, `0x163`, `0x164`, `0x175`, `0x176`, `0x177`, `0x178`, `0x179`, `0x17A`, `0x1C5`, `0x1C6`, `0x264`, `0x265`, `0x266`, `0x267`, `0x2A6`, `0x2A7`, `0x2A8`, `0x2A9`, `0x2AA`, `0x2B0`, `0x2B1`, `0x2B6`, `0x2B7`, `0x2BA`, `0x2BB`, `0x2BC`, `0x2BD`, `0x2BE`

Stored: `0x0AE`, `0x0AF`, `0x0B0`, `0x0B1`, `0x0B2`, `0x0B3`, `0x0B4`, `0x0B5`, `0x0B6`, `0x0B7`, `0x0B8`, `0x0B9`, `0x0BA`, `0x0BB`, `0x0BC`, `0x0BD`, `0x0BE`, `0x0BF`, `0x0C0`, `0x0C1`, `0x0C2`, `0x0C3`, `0x0C4`, `0x0C5`, `0x0C6`, `0x0C7`, `0x0C8`, `0x0C9`, `0x0CA`, `0x0CC`, `0x0CD`, `0x0F4`, `0x0F5`, `0x0F6`, `0x0F7`, `0x12B`, `0x12C`, `0x12D`, `0x12E`, `0x12F`, `0x130`, `0x131`, `0x132`, `0x155`, `0x156`, `0x157`, `0x158`, `0x159`, `0x165`, `0x166`, `0x167`, `0x168`, `0x169`, `0x17C`, `0x17D`, `0x17E`, `0x17F`, `0x180`, `0x181`, `0x1CB`, `0x1CC`, `0x269`, `0x26A`, `0x26B`, `0x26C`, `0x2AB`, `0x2AC`, `0x2AD`, `0x2AE`, `0x2AF`, `0x2B2`, `0x2B3`, `0x2B8`, `0x2B9`, `0x2BF`, `0x2C0`, `0x2C1`, `0x2C2`, `0x2C3`

## Ids that always send the same byte

Of no use in a log. The value is what the ROM sends with all RAM at 0.

`0x001` = 138, `0x002` = 18, `0x003` = 88, `0x004` = 112, `0x005` = 7, `0x00B` = 0, `0x00C` = 128, `0x016` = 0, `0x017` = 0, `0x01A` = 0, `0x01B` = 0, `0x02A` = 40, `0x02F` = 0, `0x039` = 0, `0x03A` = 0, `0x043` = 128, `0x045` = 0, `0x047` = 0, `0x067` = 0, `0x06B` = 0, `0x06C` = 0, `0x06D` = 0, `0x08C` = 0, `0x0D4` = 0, `0x0DA` = 255, `0x0DB` = 32, `0x0DC` = 4, `0x0DD` = 0, `0x0DE` = 0, `0x0DF` = 0, `0x0EF` = 0, `0x0F8` = 0, `0x104` = 0, `0x10B` = 64, `0x10C` = 128, `0x113` = 40, `0x114` = 0, `0x115` = 0, `0x116` = 0, `0x117` = 0, `0x118` = 50, `0x119` = 50, `0x11A` = 0, `0x11B` = 0, `0x11C` = 0, `0x11D` = 0, `0x11E` = 0, `0x122` = 0, `0x174` = 0, `0x17B` = 0, `0x19A` = 128, `0x1C0` = 0, `0x263` = 0, `0x268` = 0, `0x271` = 128, `0x272` = 0, `0x273` = 40

All other ids below `0x350` (503 of 848) are empty.
