# Standard logger ids of this ROM

Made by `scripts/trace/emu_ssm_ids.py --write` from the ROM code itself (corrections item 400). ROM 20.19c; same table in stock and 20.19e.

A standard id (`paramid = 0x0000NN`) costs **one byte** of the log request per id. A RAM float costs four. Where both exist, the id is cheaper but coarser.

**value = raw x step + offset**, in the unit of the RAM cell (pressures are in mmHg, so one step of 7.5 = 1 kPa). Two ids for one value = high byte and low byte: read the first with `databits = 16`.
Cell names are project labels: a lead, not proof. The cell, step and offset are measured.

## Numbers

| Id | RAM cell | Project label | Step | Offset |
|---|---|---|---|---|
| `0x000` | `[8F0B]` |  | raw byte | |
| `0x007` | `[AF73]` | diag_fault_history_byte | raw byte | |
| `0x008` | `[4144]` | coolant_temp_from_adc | 1 | -40 |
| `0x009` | `[76D4]` | afc_factor_76D4 | 0.0078125 | -1 |
| `0x00A` | `[7878]` | fuel_enrichment_B | 0.0078125 | -1 |
| `0x00D` | `[620C]` | manifold_pressure_map | 7.50063 | 0 |
| `0x00E` | `[6624]` (high byte) | rpm_current | 0.25 | 0 |
| `0x00F` | `[6624]` (low byte) | rpm_current | 0.25 | 0 |
| `0x010` | `[6600]` |  | 1 | 0 |
| `0x011` | `[7E90]` | timing_final_slot0 | 0.5 | -64 |
| `0x012` | `[4128]` |  | 1 | -40 |
| `0x013` | `[63C4]` (high byte) | mass_airflow_gps | 0.01 | 0 |
| `0x014` | `[63C4]` (low byte) | mass_airflow_gps | 0.01 | 0 |
| `0x015` | `[62D4]` | throttle_plate_measured_P13 | 0.313725 | 0 |
| `0x018` | `[43FC]` (high byte) | sensor_misc_state | 0.005 | 0 |
| `0x019` | `[43FC]` (low byte) | sensor_misc_state | 0.005 | 0 |
| `0x01C` | `[4130]` | battery_voltage | 0.08 | 0 |
| `0x01D` | `[4042]` | maf_sensor_adc_counts | 0.02 | 0 |
| `0x020` | `[7D84]` | sched_active_duration_plus_734C | 256 | 0 |
| `0x021` | `[7D88]` |  | 256 | 0 |
| `0x023` | `[689C]` |  | 7.50063 | 0 |
| `0x024` | `[689C]` and `[620C]` | manifold_pressure_map | 7.50063 | -960.081 |
| `0x028` | `[8260]` and `[828C]` |  | 0.5 | -64 |
| `0x029` | `[64D8]` | accel_pedal_angle | 0.392157 | 0 |
| `0x02E` | `[6388]` |  | 0.02 | 0 |
| `0x030` | `[5C98]` | wastegate_duty_pct | 0.392 | 0 |
| `0x032` | `[69F0]` | ratio_0to1_69F0 | 0.392157 | 0 |
| `0x033` | `[403A]` |  | 0.02 | 0 |
| `0x034` | `[4046]` |  | 0.02 | 0 |
| `0x03B` | `[8354]` | fuel_pump_duty_pct | 0.391389 | 0 |
| `0x03C` | `[9164]` | cam_position_ch0_f32 | 1 | -50 |
| `0x03D` | `[9168]` | cam_position_ch1_f32 | 1 | -50 |
| `0x03E` | `[91C4]` | cam_duty_ch0_f32 | 0.392157 | 0 |
| `0x03F` | `[91C8]` | cam_duty_ch1_f32 | 0.392157 | 0 |
| `0x040` | `[643C]` | gbr_adc_643C | 0.032 | 0 |
| `0x041` | `[6448]` |  | 0.032 | 0 |
| `0x042` | `[40E0]` | front_o2_sensor_ma | 0.125 | -16 |
| `0x044` | `[40C8]` | front_o2_resistance_ohms | 1 | 0 |
| `0x046` | `[653C]` | front_o2_lambda_atm_comp | 0.0078125 | 0 |
| `0x060` | `[36BE]` | startup_reinit_request_word | raw byte | |
| `0x06F` | `[8F04]` |  | 1 | 0 |
| `0x070` | `[36BA]` | idle_offset_count_pair_36BA | raw byte | |
| `0x071` | `[36BC]` | idle_offset_count_pair_36BC | raw byte | |
| `0x083` | `[8F11]` |  | raw byte | |
| `0x089` | `[8F1D]` |  | raw byte | |
| `0x08A` | `[8F1E]` |  | raw byte | |
| `0x08B` | `[837C]` | gbr_idle_837C | raw byte | |
| `0x0AB` | `[837D]` |  | raw byte | |
| `0x0CB` | `[340E]` |  | raw byte | |
| `0x0CE` | `[9FD1]` | misfire_mon_index_count_9FD1 | raw byte | |
| `0x0CF` | `[9FD2]` | misfire_count_cyl2_200 | raw byte | |
| `0x0D0` | `[7904]` | cl_target_trim_7904 | 0.00078125 | -0.05 |
| `0x0D1` | `[318C]` | ctl7904_centre_rec | 0.0078125 | -1 |
| `0x0D8` | `[9FD3]` | misfire_count_cyl3_200 | raw byte | |
| `0x0D9` | `[9FD4]` | misfire_count_cyl4_200 | raw byte | |
| `0x0E0` | `[8F0C]` |  | raw byte | |
| `0x0E1` | `[83AC]` | idle_workspace_GBR | raw byte | |
| `0x0E2` | `[8F0E]` |  | raw byte | |
| `0x0E3` | `[8F0F]` |  | raw byte | |
| `0x0E4` | `[8F10]` |  | raw byte | |
| `0x0E5` | `[8378]` | gbr_idle_8378 | raw byte | |
| `0x0E6` | `[8379]` |  | raw byte | |
| `0x0E7` | `[837A]` |  | raw byte | |
| `0x0E8` | `[36B8]` |  | raw byte | |
| `0x0F9` | `[3234]` | ram_IAM | 0.0625 | 0 |
| `0x0FA` | `[8D4C]` | servo_duty_percent | 0.78125 | -100 |
| `0x0FB` | `[6598]` | supply_volts_4034 | 0.08 | 0 |
| `0x100` | `[4028]` |  | 0.02 | 0 |
| `0x101` | `[4024]` | ATU_primary_ctrl | 0.02 | 0 |
| `0x102` | `[4038]` |  | 0.02 | 0 |
| `0x103` | `[4036]` |  | 0.02 | 0 |
| `0x108` | `[4108]` | pressure_mmhg_4108 | 7.50063 | 0 |
| `0x10A` | `[20CC]` | hold_ctl_setpoint_A_rec | 1 | 0 |
| `0x10D` | `[5EC0]` | fuel_sender_ohms | 0.8 | 0 |
| `0x10E` | `[3140]` | odometer_2km | raw byte | |
| `0x10F` | `[3140]` | odometer_2km | raw byte | |
| `0x110` | `[250C]` | fault_map_kept | raw byte | |
| `0x111` | `[250E]` |  | raw byte | |
| `0x112` | `[2510]` |  | raw byte | |
| `0x133` | `[61CC]` | cruise_off_reason_switches | raw byte | |
| `0x134` | `[61CD]` | cruise_off_reason_driving | raw byte | |
| `0x135` | `[61CE]` |  | raw byte | |
| `0x136` | `[61CF]` |  | raw byte | |
| `0x137` | `[20D4]` | system_init_flags_B | raw byte | |
| `0x138` | `[20D6]` |  | raw byte | |
| `0x139` | `[20D8]` |  | raw byte | |
| `0x13A` | `[20DA]` | cruise_main_refused_reasons | raw byte | |
| `0x13B` | `[B018]` | obd_session | raw byte | |
| `0x16A` | `[5DB6]` |  | raw byte | |
| `0x182` | `[68D8]` (high byte) | sai_air_mass_flow_68D8 | 0.01 | 0 |
| `0x183` | `[68D8]` (low byte) | sai_air_mass_flow_68D8 | 0.01 | 0 |
| `0x188` | `[8F1F]` |  | raw byte | |
| `0x18A` | `[8F22]` | ssm_18A_byte | raw byte | |
| `0x18B` | `[8F12]` |  | raw byte | |
| `0x18C` | `[5D70]` |  | 0.1 | -12.8 |
| `0x18D` | `[8F21]` |  | raw byte | |
| `0x18F` | `[8F20]` |  | raw byte | |
| `0x190` | `[8F23]` |  | raw byte | |
| `0x191` | `[8F08]` | cl_readiness_A_input | raw byte | |
| `0x192` | `[8F09]` |  | raw byte | |
| `0x194` | `[8F13]` |  | raw byte | |
| `0x198` | `[8E94]` |  | raw byte | |
| `0x199` | `[828C]` |  | 0.25 | -32 |
| `0x1B2` | `[840D]` |  | raw byte | |
| `0x1BA` | `[61D0]` |  | raw byte | |
| `0x1BB` | `[20DC]` |  | raw byte | |
| `0x200` | `[69B0]` |  | raw byte | |
| `0x201` | `[69B0]` |  | raw byte | |
| `0x202` | `[69B0]` |  | raw byte | |
| `0x203` | `[69B0]` |  | raw byte | |
| `0x274` | `[8F14]` |  | raw byte | |
| `0x2A3` | `[8F15]` |  | raw byte | |
| `0x2B5` | `[8F16]` | ssm_2B5_timing_mode_byte | raw byte | |

## Switches: one id, up to eight bits

"inverted" = the bit is 0 when the cell is 1.

| Id | Bits |
|---|---|
| `0x061` | bit 0x22: `[65AD]` test_mode_connector_raw, bit 2: `[8F24]` ssm_18B_keepalive_flag, bit 3: `[68EE]`, bit 6: `[65B1]` (inverted), bit 7: `[AE0F]` service_lamp_blink |
| `0x062` | bit 1: `[65C4]` ac_switch, bit 2: `[65AB]` power_steering_switch, bit 3: `[65A9]` ignition_switch_gated_copy, bit 4: `[65BA]`, bit 5: `[65CE]`, bit 6: `[85D7]` accel_released_flag_85D7, bit 7: `[65AC]` neutral_switch_raw |
| `0x063` | bit 2: `[81BA]` KNOCK_FLAG, bit 4: `[7913]`, bit 6: `[65CF]` starter_switch, bit 7: `[65B3]` handle_strap_raw |
| `0x064` | bit 0: `[65C3]` ac_mid_pressure_switch, bit 2: `[65C9]` wiper_rx, bit 3: `[65C6]` lights_on_rx, bit 4: `[65C7]` blower_on_rx, bit 5: `[65C8]` rear_defogger_rx, bit 6: `[8F17]` scan_tool_status_bits |
| `0x065` | bit 0: `[65B5]`, bit 4: `[8E0B]` fan_2_on, bit 5: `[8E0A]` fan_1_on, bit 7: `[5BE2]` engine_condition_flags |
| `0x066` | bit 5: `[90BB]` tgv_direction_open, bit 6: `[9094]` tgv_motor_duty, bit 7: `[6A54]` |
| `0x068` | bit 0: `[5F94]` rx_torque_down_bit, bit 1: `[5DDF]` torque_cap_not_able, bit 2: `[7D2E]`, bit 3: `[8040]`, bit 4: `[6A5C]`, bit 5: `[65B7]` (inverted), bit 6: `[65B6]` (inverted) |
| `0x069` | bit 5: `[5DD7]` (inverted) |
| `0x06A` | bit 1: `[5DDC]` |
| `0x06E` | bit 7: `[5EDE]` |
| `0x0D5` | bit 7: `[B019]` obd_access_passed |
| `0x0D6` | bit 0: `[5DBC]` |
| `0x0D7` | bit 0: `[5FD6]`, bit 1: `[5FD7]`, bit 2: `[8E7F]`, bit 3: `[8E46]` sai_pump_on, bit 4: `[8E80]`, bit 5: `[B01A]`, bit 6: `[5EBE]` body_unit_counter_stuck, bit 7: `[5EBC]` body_unit_lost |
| `0x120` | bit 0: `[7234]`, bit 1: `[7235]`, bit 2: `[5DBA]` gbr_io_5DBA, bit 3: `[6310]`, bit 4: `[64F3]`, bit 6: `[8CA8]` |
| `0x121` | bit 0: `[5FC8]`, bit 1: `[5FC1]` cruise_main_raw, bit 3: `[5FC4]` brake_switch_raw, bit 4: `[5FC3]` cruise_resume_raw, bit 5: `[5FC2]` cruise_set_raw, bit 6: `[5FC5]`, bit 7: `[65D0]` clutch_switch |
| `0x193` | bit 7: `[7D4C]` |
| `0x196` | bit 1: `[7E60]`, bit 2: `[7E58]`, bit 5: `[65D4]`, bit 7: `[AD44]` engine_lamp_on |

## Trouble codes, eight per id

This drive: `0x08E`, `0x08F`, `0x090`, `0x091`, `0x092`, `0x093`, `0x094`, `0x095`, `0x096`, `0x097`, `0x098`, `0x099`, `0x09A`, `0x09B`, `0x09C`, `0x09D`, `0x09E`, `0x09F`, `0x0A0`, `0x0A1`, `0x0A2`, `0x0A3`, `0x0A4`, `0x0A5`, `0x0A6`, `0x0A7`, `0x0A8`, `0x0A9`, `0x0AA`, `0x0AC`, `0x0AD`, `0x0F0`, `0x0F1`, `0x0F2`, `0x0F3`, `0x123`, `0x124`, `0x125`, `0x126`, `0x127`, `0x128`, `0x129`, `0x12A`, `0x150`, `0x151`, `0x152`, `0x153`, `0x154`, `0x160`, `0x161`, `0x162`, `0x163`, `0x164`, `0x175`, `0x176`, `0x177`, `0x178`, `0x179`, `0x17A`, `0x1C5`, `0x1C6`, `0x264`, `0x265`, `0x266`, `0x267`, `0x2A6`, `0x2A7`, `0x2A8`, `0x2A9`, `0x2AA`, `0x2B0`, `0x2B1`, `0x2B6`, `0x2B7`, `0x2BA`, `0x2BB`, `0x2BC`, `0x2BD`, `0x2BE`

Stored: `0x0AE`, `0x0AF`, `0x0B0`, `0x0B1`, `0x0B2`, `0x0B3`, `0x0B4`, `0x0B5`, `0x0B6`, `0x0B7`, `0x0B8`, `0x0B9`, `0x0BA`, `0x0BB`, `0x0BC`, `0x0BD`, `0x0BE`, `0x0BF`, `0x0C0`, `0x0C1`, `0x0C2`, `0x0C3`, `0x0C4`, `0x0C5`, `0x0C6`, `0x0C7`, `0x0C8`, `0x0C9`, `0x0CA`, `0x0CC`, `0x0CD`, `0x0F4`, `0x0F5`, `0x0F6`, `0x0F7`, `0x12B`, `0x12C`, `0x12D`, `0x12E`, `0x12F`, `0x130`, `0x131`, `0x132`, `0x155`, `0x156`, `0x157`, `0x158`, `0x159`, `0x165`, `0x166`, `0x167`, `0x168`, `0x169`, `0x17C`, `0x17D`, `0x17E`, `0x17F`, `0x180`, `0x181`, `0x1CB`, `0x1CC`, `0x269`, `0x26A`, `0x26B`, `0x26C`, `0x2AB`, `0x2AC`, `0x2AD`, `0x2AE`, `0x2AF`, `0x2B2`, `0x2B3`, `0x2B8`, `0x2B9`, `0x2BF`, `0x2C0`, `0x2C1`, `0x2C2`, `0x2C3`

## Ids that always send the same byte

Of no use in a log. The value is what the ROM sends with all RAM at 0.

`0x001` = 138, `0x002` = 18, `0x003` = 88, `0x004` = 112, `0x005` = 7, `0x00B` = 0, `0x00C` = 128, `0x016` = 0, `0x017` = 0, `0x01A` = 0, `0x01B` = 0, `0x02A` = 40, `0x02F` = 0, `0x039` = 0, `0x03A` = 0, `0x043` = 128, `0x045` = 0, `0x047` = 0, `0x067` = 0, `0x06B` = 0, `0x06C` = 0, `0x06D` = 0, `0x08C` = 0, `0x0D4` = 0, `0x0DA` = 255, `0x0DB` = 32, `0x0DC` = 4, `0x0DD` = 0, `0x0DE` = 0, `0x0DF` = 0, `0x0EF` = 0, `0x0F8` = 0, `0x104` = 0, `0x10B` = 64, `0x10C` = 128, `0x113` = 40, `0x114` = 0, `0x115` = 0, `0x116` = 0, `0x117` = 0, `0x118` = 50, `0x119` = 50, `0x11A` = 0, `0x11B` = 0, `0x11C` = 0, `0x11D` = 0, `0x11E` = 0, `0x122` = 0, `0x174` = 0, `0x17B` = 0, `0x19A` = 128, `0x1C0` = 0, `0x263` = 0, `0x268` = 0, `0x271` = 128, `0x272` = 0, `0x273` = 40

All other ids below `0x350` (503 of 848) are empty.
