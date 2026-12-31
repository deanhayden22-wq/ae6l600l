# Numbers no definition names: Open loop, idle fuel, fuel cuts, torque cuts

378 single numbers read by the code at `0x036000`..`0x03FFFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
**What stands out**

* **The tune changed none of these numbers.** 20.19c and 20.19e carry the stock value in every row.
* **Fuel after an overrun cut:** `0x0CC410`..`0x0CC41C` = 0.15, all four the same.
* **Overrun cut, resume speed:** the adders on top of the defined table are `0x0CC4B0` = 300, `0x0CC4B8` = 1100, `0x0CC4C0` = 1000 and `0x0CC4C8` = 600 rpm, each used only under its own condition.
* **Boost-limit fuel cut:** it lets go 168 mmHg (3.2 psi) under its limit (`0x0CC534`). Item 418: in 20.19c/e a pressure sensor code comes first.
* **Parked rev limit** (item 223): 5600 / 4000 / 2600 rpm, fuel back under 1250 rpm (`0x0CC588`..`0x0CC5AC`).
* **Throttle fault cut** (item 223): the engine is held at or under 3000 rpm or 1000 rpm (`0x0CC5C0`, `0x0CC5CC`), only with a throttle fault.
* **Fuel balance between cylinders at idle:** at most 3 % (`0x0CC3BC`, `0x0CC3C0`), under 900 rpm and load 0.5, coolant from 70 °C.
* **Exhaust temperature estimate:** 930 (`0x0CC210`, `0x0CC214`) is the limit above which the wait before open loop is dropped. The wait is 0 in the tune anyway.
* **Not in use, all zero:** `0x0CC2F4`..`0x0CC348` (a coolant and air temperature fuel factor and a neutral-gear trim) and `0x0CC350`..`0x0CC3A0` (an idle fuel correction).
* **Second speed limiter:** needs 10000 rpm (`0x0CC530`), so it never acts.
<!-- notes -->

| Address | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|
| `0x0C1491` | u8 | 0 | same | **it** = 1 | `0x03FCA2` closed_throttle_base_timing_7F18 |
| `0x0C2220` | u16 | 625 | same | [7C84] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C2222` | u16 | 625 | same | [7C86] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C2224` | u16 | 625 | same | [7C88] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C2226` | u16 | 625 | same | [7C8A] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0C30C0` | u16 | 78 | same | [7E70] >= **it** | `0x03E6E0` quiet_pressure_store |
| `0x0C30C2` | u16 | 16 | same | [68A0] >= **it** | `0x03E77E` atm_estimate_slow_copy |
| `0x0C34DC` | f32 | 0.0313 | same | [7E68] = smooth([7E64], [7E68], **it**)<br>returns 0x05CC9A() or smooth([7E64], [7E68], **it**) | `0x03E77E` atm_estimate_slow_copy |
| `0x0C34E0` | f32 | 100 | same | **it** > [69F4] | `0x03E6E0` quiet_pressure_store |
| `0x0C4200` | f32 | -40 | same | **it** > [7A68] | `0x0371E6` write_7A44_fuel_addend |
| `0x0C56B4` | f32 | -38.303 | same | [AC6C] > **it** | `0x03E2BC` leak_test_out1_soak |
| `0x0C56B8` | f32 | -36.96 | same | [AC6C] > **it** | `0x03E2BC` leak_test_out1_soak |
| `0x0C56BC` | f32 | -38.303 | same | [AC6C] > **it** | `0x03E4C4` leak_test_out2_soak |
| `0x0C56C0` | f32 | -36.96 | same | [AC6C] > **it** | `0x03E4C4` leak_test_out2_soak |
| `0x0CBBD8` | u8 | 0 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBD9` | u8 | 6 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBDA` | u8 | 12 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBDB` | u8 | 18 | same | [65F0] = **it** | `0x039820` post_cut_wait_per_firing |
| `0x0CBBF2` | u8 | 90 | same | **it** = 90 | `0x03606C` ol_enrichment_update |
| `0x0CBBF3` | u8 | 6 | same | [7A3F] >= **it** | `0x036F76` hot_enrichment_load_gate_7A28 |
| `0x0CBBF4` | u8 | 0 | same | [7A40] >= **it** | `0x036F76` hot_enrichment_load_gate_7A28 |
| `0x0CBBF5` | u8 | 23 | same | [7A50] >= **it** | `0x03726A` vapour_flow_share_7A48 |
| `0x0CBBF6` | u8 | 16 | same | [7A51] > **it** | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CBBF7` | u8 | 16 | same | [7A52] > **it** | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CBBF8` | u8 | 1 | same | **it** = 1 | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CBBF9` | u8 | 38 | same | [7AB0] >= **it** | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CBBFA` | u8 | 1 | same | ? > **it** | `0x037710` per_cyl_addend_7A78 |
| `0x0CBBFB` | u8 | 2 | same | ? >= **it** | `0x037710` per_cyl_addend_7A78 |
| `0x0CBBFC` | u8 | 0 | same | **it** = 0<br>**it** = 16 | `0x038002` neutral_fuel_mode |
| `0x0CBBFD` | u8 | 32 | same | [7AF1] >= **it** | `0x038076` trip_trim_7AE4_off |
| `0x0CBBFE` | u8 | 0 | same | [7B3C] >= **it** | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CBBFF` | u8 | 4 | same | argument r5 of 0x03949E: **it** | `0x038E64` edge_seeded_hold_decay_block_7B7C |
| `0x0CBC00` | u8 | 0 | same | argument r5 of 0x03949E: **it** | `0x038E64` edge_seeded_hold_decay_block_7B7C |
| `0x0CBC01` | u8 | 8 | same | argument r5 of 0x03949E: **it** | `0x038E64` edge_seeded_hold_decay_block_7B7C |
| `0x0CBC02` | u8 | 0 | same | argument r5 of 0x03949E: **it** | `0x038E64` edge_seeded_hold_decay_block_7B7C |
| `0x0CBC03` | u8 | 0 | same | [7BD0] = **it** | `0x039868` post_cut_wait_count |
| `0x0CBC04` | u8 | 2 | same | **it** > [6810] | `0x0399FE` write_7BE0_enable |
| `0x0CBC05` | u8 | 0 | same | **it** = 0<br>**it** = 1<br>**it** = 2 | `0x039B1E` rpm_step_flag_7BE1 |
| `0x0CBC06` | u8 | 1 | same | **it** = 0 | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CBC07` | u8 | 1 | same | [7C62] = **it**<br>returns **it** or stopped? | `0x03A5E4` tipin_factor_start<br>`0x03A97A` tipin_dfactor_reseed_and_counter_clear |
| `0x0CBC0A` | u8 | 128 | same | **it** = -128 | `0x03B3DA` overrun_count_writer |
| `0x0CBC0B` | u8 | 3 | same | [7CE7] > **it**<br>[7CE7] = **it** | `0x03BB6C` cut_speed_limiter_7CE1 |
| `0x0CBC0C` | u8 | 3 | same | [7CE6] > **it**<br>[7CE6] = **it** | `0x03BB6C` cut_speed_limiter_7CE1 |
| `0x0CBC0D` | u8 | 63 | same | [7CE9] >= **it** | `0x03BD38` boost_limit_fuel_cut |
| `0x0CBC0E` | u8 | 1 | same | **it** = 0 | `0x03C8FE` gearbox_cut_round |
| `0x0CBC0F` | u8 | 0 | same | **it** = 0 | `0x03CD4A` step_7D68_and_store |
| `0x0CBC10` | u8 | 100 | same | [7D7A] >= **it**<br>[7D78] >= **it** | `0x03CFDA`<br>`0x03D23A` step_rule_7D68 |
| `0x0CBC42` | u16 | 88 | same | [6A22] >= **it** | `0x03D21A` |
| `0x0CBC5E` | u16 | 1250 | same | [79C4] = 0 or 0 or 1250 or **it** or 0 | `0x03643A` ol_delay_word_update |
| `0x0CBC60` | u16 | 1250 | same | [79C4] = 0 or 0 or **it** or 1250 or 0 | `0x03643A` ol_delay_word_update |
| `0x0CBC64` | u16 | 0 | same | [79F0] >= **it** | `0x03643A` ol_delay_word_update |
| `0x0CBC66` | u16 | 0 | same | [67EC] >= **it** | `0x036AB2` drive_off_enrich_trigger_7A0C |
| `0x0CBC68` | u16 | 56 | same | [7A0E] >= **it** | `0x036AB2` drive_off_enrich_trigger_7A0C |
| `0x0CBC6A` | u16 | 188 | same | ([7A1C] + 1) >= **it**<br>[7A1C] >= **it**<br>[7A1C] = **it** or ([7A1C] + 1) | `0x036C48` post_start_7A14_count_and_limit<br>`0x036D14` post_start_7A14_step_down |
| `0x0CBC6C` | u16 | 11250 | same | [67EC] >= **it** | `0x036D14` post_start_7A14_step_down |
| `0x0CBC6E` | u16 | 624 | same | [67EC] >= **it** | `0x036C48` post_start_7A14_count_and_limit |
| `0x0CBC70` | u16 | 1250 | same | [67EC] >= **it** | `0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CBC72` | u16 | 75 | same | [67EC] >= **it** | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CBC74` | u16 | 7500 | same | [67EC] > **it** | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CBC76` | u16 | 20 | same | [7AEC] >= **it** | `0x038076` trip_trim_7AE4_off |
| `0x0CBC78` | u16 | 322 | same | [7AEC] >= **it** | `0x037FBA` trip_count_31B8 |
| `0x0CBC7A` | u16 | 0 | same | [67EC] >= **it** | `0x03817C` idle_correction_permission_dead |
| `0x0CBC7C` | u16 | 0 | same | [67EC] >= **it** | `0x03817C` idle_correction_permission_dead |
| `0x0CBC84` | u16 | 0 | same | [7B3A] >= **it** | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CBC8A` | u16 | 0 | same | [7B3A] >= **it** | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CBC8C` | u16 | 0 | same | [7BB2] >= **it** | `0x039668` rear_o2_rich_hold_7BB0 |
| `0x0CBC8E` | u16 | 0 | same | [7C02] >= **it** | `0x039E6E` cl_limit_flags_off |
| `0x0CBC90` | u16 | 625 | same | [7CAA] > **it** | `0x03AE6C` overrun_tier_comparator |
| `0x0CBC92` | u16 | 0 | same | **it** = 0<br>? >= **it**<br>[7C8C] = **it** or 13 | `0x03AE6C` overrun_tier_comparator<br>`0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBC94` | u16 | 750 | same | [67EC] >= **it** | `0x03B3DA` overrun_count_writer |
| `0x0CBC96` | u16 | 0 | same | [7CAC] >= **it**<br>[7CAE] >= **it** | `0x03B3DA` overrun_count_writer |
| `0x0CBC98` | u16 | 31 | same | [7CB0] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CBC9A` | u16 | 88 | same | [7CA8] >= **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CBC9C` | u16 | 188 | same | [7C82] >= **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CBC9E` | u16 | 13 | same | **it** >= 0<br>[7C8C] = 0 or **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBCC0` | u16 | 38 | same | [5E74] >= **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBD92` | u16 | 250 | same | [7C80] = **it** | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CBD94` | u16 | 201 | same | [7D74] >= **it** | `0x03CFDA` |
| `0x0CBD96` | u16 | 125 | same | [7CC8] >= **it** | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CBD98` | u16 | 125 | same | [7CD6] >= **it** | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CBD9A` | u16 | 469 | same | [7CCA] >= **it** | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CBD9C` | u16 | 1094 | same | [7CCC] >= **it** | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CBD9E` | u16 | 4688 | same | [7CCE] >= **it** | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CBDA0` | u16 | 4688 | same | [7CD0] >= **it** | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CBDA2` | u16 | 65535 | same | [7D0E] >= **it** | `0x03C67A` torque_cut_count_7D0C |
| `0x0CBDA4` | u16 | 1250 | same | [7D0C] = **it** | `0x03C67A` torque_cut_count_7D0C |
| `0x0CBDA6` | u16 | 250 | same | [7D1C] > **it** | `0x03C6F0` ext_cut_hold_flag |
| `0x0CBDA8` | u16 | 1000 | same | [9FA6] >= **it** | `0x03A230` misfire_count_to_flag_7C18 |
| `0x0CBDAA` | u16 | 18 | same | [9FAA] >= **it** | `0x03A230` misfire_count_to_flag_7C18 |
| `0x0CBDAC` | u16 | 65535 | same | ? > **it** | `0x03A230` misfire_count_to_flag_7C18 |
| `0x0CBDAE` | u16 | 0 | same | ? > **it** | `0x03A230` misfire_count_to_flag_7C18 |
| `0x0CBDB0` | u16 | 18750 | same | [7C22] >= **it** | `0x03A4FE` high_load_flag_7C20 |
| `0x0CBDB2` | u16 | 0 | same | [7C24] >= **it** | `0x03A4FE` high_load_flag_7C20 |
| `0x0CBDB4` | u32 | 30800 | same | returns **it**<br>argument r4 of 0x009E44: **it** | `0x03D634` get_cal_0CBDB4<br>`0x03D640` |
| `0x0CBF40` | f32 | 1.05 | same | [7BDC] = **it**<br>[7BD8] = 0.95 or **it** or max(([7BD8] - 0.1), table 0AD348)<br>[7BDC] = min(0.95, **it**) or min(**it**, **it**) | `0x0399EE` cl_target_max_start<br>`0x039D1C` cl_target_max_by_rear_trim_7BDC |
| `0x0CC1CC` | f32 | 5800 | same | 6100 or 3500 or 3500 or 3500 or 3500 or 3500 or 4300 or **it** > [6624] | `0x03643A` ol_delay_word_update |
| `0x0CC1D4` | f32 | 4300 | same | 6100 or 3500 or 3500 or 3500 or 3500 or 3500 or **it** or 5800 > [6624] | `0x03643A` ol_delay_word_update |
| `0x0CC1DC` | f32 | 691.9 | same | **it** > [6898] | `0x03643A` ol_delay_word_update |
| `0x0CC1E0` | f32 | 699.9 | same | **it** > [6898] | `0x03643A` ol_delay_word_update |
| `0x0CC1E4` | f32 | 90 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC1E8` | f32 | 91 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC1EC` | f32 | 90 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC1F0` | f32 | 91 | same | **it** > [62DC] | `0x03643A` ol_delay_word_update |
| `0x0CC20C` | f32 | 4800 | same | **it** > [6624] | `0x03643A` ol_delay_word_update |
| `0x0CC210` | f32 | 930 | same | **it** or 930 > [79A4]<br>(**it** - 0) or (**it** or 930 - 0) > [79A4] | `0x03643A` ol_delay_word_update |
| `0x0CC214` | f32 | 930 | same | 930 or **it** > [79A4]<br>(930 - 0) or (930 or **it** - 0) > [79A4] | `0x03643A` ol_delay_word_update |
| `0x0CC218` | f32 | 0 | same | (930 - **it**) or (930 or 930 - **it**) > [79A4] | `0x03643A` ol_delay_word_update |
| `0x0CC21C` | f32 | 10000 | same | **it** > [79A8] | `0x03643A` ol_delay_word_update |
| `0x0CC220` | f32 | 10000 | same | **it** > [79A8] | `0x03643A` ol_delay_word_update |
| `0x0CC224` | f32 | 20 | same | [79AC] > ([79AC] + **it**)<br>\|[79AC] - [79AC]\| > **it**<br>([79AC] - **it**) > [79AC] | `0x036848` exhaust_temp_estimate |
| `0x0CC228` | f32 | 2000 | same | **it** > [6624] | `0x036AB2` drive_off_enrich_trigger_7A0C |
| `0x0CC22C` | f32 | 0 | same | **it** > [65FC] | `0x036AB2` drive_off_enrich_trigger_7A0C |
| `0x0CC230` | f32 | 0.004 | same | [7A08] = max(([7A08] - **it**), 0)<br>returns table 0AC620 or max(([7A08] - **it**), 0) | `0x036B48` drive_off_enrich_7A08 |
| `0x0CC234` | f32 | 79 | same | **it** > [6350] | `0x036BF4` post_start_7A14_start_value |
| `0x0CC238` | f32 | 0 | same | **it** > [6364] | `0x036BF4` post_start_7A14_start_value |
| `0x0CC23C` | f32 | 70 | same | **it** > [6350]<br>**it** > [6354] | `0x036BF4` post_start_7A14_start_value<br>`0x037604` per_cyl_counter_gate_37604 |
| `0x0CC240` | f32 | 0 | same | **it** > [6364] | `0x036BF4` post_start_7A14_start_value |
| `0x0CC244` | f32 | 0.3 | same | [7A18] = **it** | `0x036BF4` post_start_7A14_start_value |
| `0x0CC248` | f32 | 0 | same | [7A18] = **it** | `0x036BF4` post_start_7A14_start_value |
| `0x0CC24C` | f32 | 0.2 | same | [7A18] = max(([7A18] - 0.01), **it**)<br>returns max(([7A18] - 0.3), 0) or max(([7A18] - 0.01), **it**) | `0x036D14` post_start_7A14_step_down |
| `0x0CC250` | f32 | 0.01 | same | [7A18] = max(([7A18] - **it**), 0.2)<br>[7A18] = max(([7A18] - **it**), 0)<br>returns max(([7A18] - 0.3), 0) or max(([7A18] - **it**), 0.2) | `0x036D14` post_start_7A14_step_down |
| `0x0CC254` | f32 | 0.3 | same | [7A18] = max(([7A18] - **it**), 0)<br>returns max(([7A18] - **it**), 0) or max(([7A18] - 0.01), 0.2) | `0x036D14` post_start_7A14_step_down |
| `0x0CC258` | f32 | 0.15 | same | [7A14] = min([7A18], **it**)<br>returns min([7A18], **it**) | `0x036C48` post_start_7A14_count_and_limit |
| `0x0CC25C` | f32 | 119.5 | same | **it** > [6350] | `0x036F76` hot_enrichment_load_gate_7A28 |
| `0x0CC260` | f32 | 100 | same | **it** > [7A2C] | `0x03700A` hot_enrichment_gates |
| `0x0CC264` | f32 | 101 | same | **it** > [7A2C] | `0x03700A` hot_enrichment_gates |
| `0x0CC268` | f32 | 8.96 | same | **it** > [7A30] | `0x03700A` hot_enrichment_gates |
| `0x0CC26C` | f32 | 0 | same | **it** > [7A34] | `0x03700A` hot_enrichment_gates |
| `0x0CC270` | f32 | 0 | same | **it** > [7A34] | `0x03700A` hot_enrichment_gates |
| `0x0CC274` | f32 | 102 | same | **it** > [7A2C] | `0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC278` | f32 | 105 | same | **it** > [7A2C] | `0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC27C` | f32 | 12000 | same | **it** > [7A34] | `0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC280` | f32 | 12800 | same | **it** > [7A34] | `0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC284` | f32 | 0.1 | same | [7A20] = 0.1 or **it**<br>[7A38] = 0.1 or **it** | `0x036E60` hot_enrichment_start_value<br>`0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC288` | f32 | 0.1 | same | [7A20] = **it** or 0.1<br>[7A38] = **it** or 0.1 | `0x036E60` hot_enrichment_start_value<br>`0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC28C` | f32 | 0.2 | same | [7A38] = 0.2 or **it** | `0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC290` | f32 | 0.2 | same | [7A38] = **it** or 0.2 | `0x036E86` hot_coolant_enrichment_7A20 |
| `0x0CC294` | f32 | 0.5 | same | [7A44] = min((([7D6C] * [7A48]) * 100), **it**)<br>returns 0x01CF52() or min((([7D6C] * [7A48]) * 100), **it**) | `0x0371E6` write_7A44_fuel_addend |
| `0x0CC298` | f32 | 0.05 | same | **it** > [63FC] | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CC29C` | f32 | -0.05 | same | **it** > [63FC] | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CC2A0` | f32 | 0.25 | same | [7A58] = **it** or 0.25 or 0.5 or 0.25 | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CC2A4` | f32 | 0.25 | same | [7A58] = 0.25 or **it** or 0.5 or 0.25 | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CC2A8` | f32 | 0.5 | same | [7A58] = 0.25 or 0.25 or **it** or 0.25 | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CC2AC` | f32 | 0.25 | same | [7A58] = 0.25 or 0.25 or 0.5 or **it** | `0x037492` vapour_flow_lag_gain_7A58 |
| `0x0CC2B0` | f32 | 720 | same | **it** > [8EAC] | `0x03740C` vapour_flow_sum_3194 |
| `0x0CC2B4` | f32 | 6.3 | same | **it** > [62F8] | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CC2B8` | f32 | 300 | same | [6624] > **it** | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CC2BC` | f32 | 500 | same | **it** > [620C] | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CC2C0` | f32 | 100 | same | **it** > \|[895C] - [7AAC]\| | `0x037604` per_cyl_counter_gate_37604 |
| `0x0CC2C4` | f32 | 0.75 | same | [6540] > **it** | `0x037710` per_cyl_addend_7A78 |
| `0x0CC2C8` | f32 | 1 | same | [7A88] = **it**<br>[7A8C] = **it**<br>[7A90] = **it** | `0x037710` per_cyl_addend_7A78 |
| `0x0CC2CC` | f32 | 0.025 | same | [7A88] = max(([7A78] - **it**), 0.2)<br>[7A8C] = max(([7A7C] - **it**), 0.2)<br>[7A90] = max(([7A80] - **it**), 0.2) | `0x037710` per_cyl_addend_7A78 |
| `0x0CC2D0` | f32 | 0.2 | same | [7A88] = max(([7A78] - 0.025), **it**)<br>[7A8C] = max(([7A7C] - 0.025), **it**)<br>[7A90] = max(([7A80] - 0.025), **it**) | `0x037710` per_cyl_addend_7A78 |
| `0x0CC2E4` | f32 | 0.4 | same | a cell = limit(min((? + **it**), ?), 0 to ?) | `0x037710` per_cyl_addend_7A78 |
| `0x0CC2E8` | f32 | 0.0035 | same | [7A78] = limit(max(([7A78] - **it**), 0), 0 to [7A88]) | `0x037710` per_cyl_addend_7A78 |
| `0x0CC2EC` | f32 | 0.8 | same | [7A78] = limit(max(([7A78] - **it**), 0), 0 to [7A88]) | `0x037710` per_cyl_addend_7A78 |
| `0x0CC2F0` | f32 | 10000 | same | **it** > [7AD4] | `0x037B74` injector_factor_7AB4 |
| `0x0CC2F4` | f32 | 0 | same | [7AB8] = ((([31AC] * 0) + [31A4] * **it**) / 0)<br>returns ((([31AC] * 0) + [31A4] * **it**) / 0) | `0x037F00` iat_ect_soak_blend_7AB8 |
| `0x0CC2FC` | f32 | 0 | same | [7AB8] = ((([31AC] * **it**) + [31A4] * 0) / 0)<br>returns ((([31AC] * **it**) + [31A4] * 0) / 0) | `0x037F00` iat_ect_soak_blend_7AB8 |
| `0x0CC300` | f32 | 0 | same | [7AB8] = ((([31AC] * 0) + [31A4] * 0) / **it**)<br>returns ((([31AC] * 0) + [31A4] * 0) / **it**) | `0x037F00` iat_ect_soak_blend_7AB8 |
| `0x0CC304` | f32 | 0 | same | [31A4] = smooth([6364], [6364], **it**) or [6364]<br>[31A4] = smooth([6364], [31A4], **it**) | `0x037ABA` iat_ect_soak_filter_start<br>`0x037C52` iat_ect_soak_filter_task |
| `0x0CC308` | f32 | 200 | same | **it** > [6364] | `0x037ABA` iat_ect_soak_filter_start |
| `0x0CC30C` | f32 | -200 | same | **it** > [6350] | `0x037ABA` iat_ect_soak_filter_start |
| `0x0CC310` | f32 | 0 | same | [31AC] = smooth([6350], [6350], **it**) or [6350]<br>[31AC] = smooth([6350], [31AC], **it**) | `0x037ABA` iat_ect_soak_filter_start<br>`0x037C52` iat_ect_soak_filter_task |
| `0x0CC314` | f32 | 0 | same | [63C4] > **it** | `0x037DD2` factor_7AB4_gate_7ADC |
| `0x0CC318` | f32 | 0 | same | [63C4] > **it** | `0x037DD2` factor_7AB4_gate_7ADC |
| `0x0CC31C` | f32 | 118 | same | **it** > [7AD8] | `0x037DD2` factor_7AB4_gate_7ADC |
| `0x0CC320` | f32 | 119 | same | **it** > [7AD8] | `0x037DD2` factor_7AB4_gate_7ADC |
| `0x0CC324` | f32 | 0 | same | [65FC] > **it** | `0x037DD2` factor_7AB4_gate_7ADC |
| `0x0CC328` | f32 | 0 | same | [65FC] > **it** | `0x037DD2` factor_7AB4_gate_7ADC |
| `0x0CC32C` | f32 | 0 | same | [7AC0] = min(([7AC0] + **it**), 1) | `0x037E70` injector_factor_part_7AC0 |
| `0x0CC330` | f32 | 0 | same | [7AC0] = max(([7AC0] - **it**), 0) | `0x037E70` injector_factor_part_7AC0 |
| `0x0CC334` | f32 | 0.0005 | same | 0 > **it**<br>[31B4] = min((**it** + [31B4]), [7AE8]) | `0x038076` trip_trim_7AE4_off |
| `0x0CC338` | f32 | 0 | same | [31B4] = **it** | `0x037F94` trip_31B4_reset |
| `0x0CC33C` | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC340` | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC344` | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC348` | f32 | 0 | same | [7AE8] = **it** | `0x03802E` neutral_fuel_target |
| `0x0CC34C` | f32 | 50 | same | **it** > [65FC] | `0x037FBA` trip_count_31B8 |
| `0x0CC350` | f32 | 0 | same | [6624] > ([895C] - **it**)<br>([895C] + **it**) > [6624] | `0x03817C` idle_correction_permission_dead |
| `0x0CC354` | f32 | 118 | same | **it** > [6354] | `0x03817C` idle_correction_permission_dead |
| `0x0CC358` | f32 | 119 | same | **it** > [6354] | `0x03817C` idle_correction_permission_dead |
| `0x0CC35C` | f32 | 0 | same | **it** > [7FBC] | `0x03817C` idle_correction_permission_dead |
| `0x0CC360` | f32 | 0 | same | **it** > [65FC] | `0x03817C` idle_correction_permission_dead |
| `0x0CC364` | f32 | 0 | same | [7AF8] = ([895C] - **it**) | `0x03817C` idle_correction_permission_dead |
| `0x0CC368` | f32 | 0 | same | [89C4] > **it** | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC36C` | f32 | 0 | same | [7B10] = limit(([7B14] + ([7B08] + [7B0C]) * **it**), -1 to 1) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC370` | f32 | 0 | same | **it** > [7B24] | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC374` | f32 | 0 | same | **it** > [89C4] | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC378` | f32 | 0 | same | [7B20] = limit(([7B24] + ([7B18] + [7B1C]) * **it**), -1 to 1) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC37C` | f32 | 0 | same | [7B34] = min((min([7B34], table 0AC698) + **it**), 1)<br>returns min((min([7B34], table 0AC698) + **it**), 1) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC380` | f32 | 0 | same | [7AF4] > **it**<br>-**it** > [7AF4] | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC384` | f32 | 0 | same | ([7AF4] - 0 or **it**)<br>max(([7AF4] - 0) or ([7AF4] - 0 or **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC388` | f32 | 0 | same | [7AF4] = max(([7AF4] - **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC38C` | f32 | 0 | same | ([7AF4] + 0 or **it**)<br>min(([7AF4] + 0) or ([7AF4] + 0 or **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC390` | f32 | 0 | same | [7AF4] = min(([7AF4] + **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC394` | f32 | 0 | same | ([7AF4] - 0 or **it**)<br>max(([7AF4] - 0) or ([7AF4] - 0 or **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC398` | f32 | 0 | same | [7AF4] = max(([7AF4] - **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC39C` | f32 | 0 | same | ([7AF4] + 0 or **it**)<br>min(([7AF4] + 0) or ([7AF4] + 0 or **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC3A0` | f32 | 0 | same | [7AF4] = min(([7AF4] + **it**), 0) | `0x0382C2` gated_dual_accumulator_bounded_output_7AF4 |
| `0x0CC3A4` | f32 | 900 | same | **it** > [6624] | `0x038940` idle_balance_fuel_gate_7B62 |
| `0x0CC3A8` | f32 | 100 | same | **it** > \|[895C] - [6624]\| | `0x038940` idle_balance_fuel_gate_7B62 |
| `0x0CC3AC` | f32 | 70 | same | **it** > [6350] | `0x038940` idle_balance_fuel_gate_7B62 |
| `0x0CC3B0` | f32 | 0.001 | same | [7B54] = min(min([7B58], [7B5C]), **it**)<br>[7B5C] = **it**<br>returns min(min([7B58], [7B5C]), **it**) | `0x0389C4` idle_balance_fuel_pick<br>`0x038D16` idle_balance_start |
| `0x0CC3B4` | f32 | 0.5 | same | **it** > [63F8] | `0x038940` idle_balance_fuel_gate_7B62 |
| `0x0CC3B8` | f32 | 0.2 | same | \|? - ?\| > **it** | `0x0389C4` idle_balance_fuel_pick |
| `0x0CC3BC` | f32 | -0.03 | same | [7B58] = \|(**it** - ?) - 0\|<br>[31BC] = limit(([31BC] + -[7B54]), **it** to 0.03) | `0x0389C4` idle_balance_fuel_pick<br>`0x038BD2` idle_balance_fuel_trims |
| `0x0CC3C0` | f32 | 0.03 | same | [7B5C] = \|(**it** - ?) - 0\|<br>[31BC] = limit(([31BC] + -[7B54]), -0.03 to **it**) | `0x0389C4` idle_balance_fuel_pick<br>`0x038BD2` idle_balance_fuel_trims |
| `0x0CC3C4` | f32 | 3600 | same | **it** > ? | `0x038E64` edge_seeded_hold_decay_block_7B7C |
| `0x0CC3C8` | f32 | 9.5 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` hyst_bits_7B9F_7BA0 |
| `0x0CC3CC` | f32 | 10 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` hyst_bits_7B9F_7BA0 |
| `0x0CC3D0` | f32 | 79.5 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` hyst_bits_7B9F_7BA0 |
| `0x0CC3D4` | f32 | 80 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` hyst_bits_7B9F_7BA0 |
| `0x0CC3D8` | f32 | 79.5 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` hyst_bits_7B9F_7BA0 |
| `0x0CC3DC` | f32 | 80 | same | **it** > [6458]<br>**it** > [645C] | `0x039316` hyst_bits_7B9F_7BA0 |
| `0x0CC3E0` | f32 | 0 | same | [7B98] = ((1 + ([73E8] + -1) * **it**) * (1 + ([7400] + -1) * 0)) | `0x038E64` edge_seeded_hold_decay_block_7B7C |
| `0x0CC3E4` | f32 | 0 | same | [7B98] = ((1 + ([73E8] + -1) * 0) * (1 + ([7400] + -1) * **it**)) | `0x038E64` edge_seeded_hold_decay_block_7B7C |
| `0x0CC3E8` | f32 | 0.03 | same | [7BAC] = limit(((1 / (([77DC] + [77D8]) + 1)) + -1), 0 to **it**) | `0x03961C` rich_target_part_from_trims |
| `0x0CC3EC` | f32 | 0 | same | [7BAC] = limit(((1 / (1 - [7800])) + -1), 0 to **it**) | `0x03952C` rich_target_part_7BA8 |
| `0x0CC3F0` | f32 | 0 | same | limit(?, 0 to 0 or **it**) | `0x03952C` rich_target_part_7BA8 |
| `0x0CC3F4` | f32 | 0 | same | **it** > [7BA8] | `0x039668` rear_o2_rich_hold_7BB0 |
| `0x0CC3F8` | f32 | 1 | same | [7BB4] > **it** | `0x039668` rear_o2_rich_hold_7BB0 |
| `0x0CC3FC` | f32 | 4000 | same | **it** > [6624] | `0x0397AC` small_pulse_factor_F |
| `0x0CC400` | f32 | 600 | same | **it** > [7344] | `0x0397AC` small_pulse_factor_F |
| `0x0CC404` | f32 | 0.25 | same | **it** > [43FC] | `0x03988E` post_cut_fuel_7BCC |
| `0x0CC408` | f32 | 1 | same | **it** > [653C] | `0x03988E` post_cut_fuel_7BCC |
| `0x0CC40C` | f32 | 0 | same | **it** > [65FC] | `0x03988E` post_cut_fuel_7BCC |
| `0x0CC410` | f32 | 0.15 | same | [7BCC] = 0.15 or **it** | `0x03988E` post_cut_fuel_7BCC |
| `0x0CC414` | f32 | 0.15 | same | [7BCC] = **it** or 0.15 | `0x03988E` post_cut_fuel_7BCC |
| `0x0CC418` | f32 | 0.15 | same | [7BCC] = 0.15 or **it** | `0x03988E` post_cut_fuel_7BCC |
| `0x0CC41C` | f32 | 0.15 | same | [7BCC] = **it** or 0.15 | `0x03988E` post_cut_fuel_7BCC |
| `0x0CC420` | f32 | 100 | same | [62F8] > **it** | `0x0399FE` write_7BE0_enable |
| `0x0CC424` | f32 | 0.25 | same | **it** > \|[64E0] - 0\|<br>(**it** + 0.25) > \|[64E0] - 0\| | `0x0399FE` write_7BE0_enable |
| `0x0CC428` | f32 | 0.25 | same | (0.25 + **it**) > \|[64E0] - 0\| | `0x0399FE` write_7BE0_enable |
| `0x0CC42C` | f32 | 0 | same | **it** > [6624] | `0x0399FE` write_7BE0_enable |
| `0x0CC430` | f32 | 10 | same | [6624] > **it** | `0x0399FE` write_7BE0_enable |
| `0x0CC434` | f32 | 1700 | same | **it** > [6624] | `0x0399FE` write_7BE0_enable |
| `0x0CC438` | f32 | 4400 | same | [6624] > **it** | `0x0399FE` write_7BE0_enable |
| `0x0CC43C` | f32 | 1.2 | same | **it** > [63F8] | `0x0399FE` write_7BE0_enable |
| `0x0CC440` | f32 | 2.8 | same | [63F8] > **it** | `0x0399FE` write_7BE0_enable |
| `0x0CC444` | f32 | 1 | same | [798C] > **it** | `0x0399FE` write_7BE0_enable |
| `0x0CC448` | f32 | 78 | same | **it** > [6350] | `0x0399FE` write_7BE0_enable |
| `0x0CC44C` | f32 | 0.98 | same | **it** > [7BD8] | `0x039D1C` cl_target_max_by_rear_trim_7BDC |
| `0x0CC450` | f32 | 0.95 | same | [7BD8] = **it** or 1.05 or max(([7BD8] - 0.1), table 0AD348)<br>[7BDC] = min(**it**, 1.05) or min(1.05, 1.05)<br>returns min(**it**, 1.05) or min(1.05, 1.05) | `0x039D1C` cl_target_max_by_rear_trim_7BDC |
| `0x0CC454` | f32 | 0.1 | same | [7BD8] = 0.95 or 1.05 or max(([7BD8] - **it**), table 0AD348) | `0x039D1C` cl_target_max_by_rear_trim_7BDC |
| `0x0CC458` | f32 | 0.0005 | same | ([7BD8] + **it**) | `0x039D1C` cl_target_max_by_rear_trim_7BDC |
| `0x0CC45C` | f32 | 0.03 | same | ([7BE4] + **it**)<br>min(([7BE4] + **it**), [7BE8]) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC460` | f32 | 0.02 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC464` | f32 | 0 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC468` | f32 | 0.03 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC46C` | f32 | 0 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC470` | f32 | 0 | same | max(([7BE4] - 0), **it**) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC474` | f32 | 0 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC478` | f32 | 0.3 | same | ([7BE4] - **it**)<br>max(([7BE4] - **it**), 0) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC47C` | f32 | 100 | same | **it** > [7BE4] | `0x039E6E` cl_limit_flags_off |
| `0x0CC480` | f32 | 0 | same | **it** > [653C] | `0x039E6E` cl_limit_flags_off |
| `0x0CC484` | f32 | 0 | same | **it** > [63C4] | `0x039E6E` cl_limit_flags_off |
| `0x0CC488` | f32 | 0 | same | **it** > [653C] | `0x039E6E` cl_limit_flags_off |
| `0x0CC48C` | f32 | 0 | same | **it** > [7BE4] | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC490` | f32 | 0 | same | [7BE4] = limit(0x03A196(), **it** to 0)<br>returns limit(0x03A196(), **it** to 0) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC494` | f32 | 0 | same | [7BE4] = limit(0x03A196(), 0 to **it**)<br>returns limit(0x03A196(), 0 to **it**) | `0x039F42` air_pump_fuel_7BE4 |
| `0x0CC4AC` | f32 | 0.096 | same | [7C34] = max(([7C34] - **it**), 1) or table 0AD3C4 or [7C34] | `0x03A8C8` tipin_factor_step |
| `0x0CC4B0` | f32 | 300 | same | [7C7C] = (((((**it** + 0) + 1100) + 1000) + 600) + 0) | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4B4` | f32 | 17 | same | **it** > [65FC] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4B8` | f32 | 1100 | same | [7C7C] = (((((300 + 0) + **it**) + 1000) + 600) + 0) | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4BC` | f32 | -50 | same | **it** > [6634] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4C0` | f32 | 1000 | same | [7C7C] = (((((300 + 0) + 1100) + **it**) + 600) + 0) | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4C4` | f32 | 0 | same | [7C7C] = (((((300 + 0) + 1100) + 1000) + 600) + **it**) | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4C8` | f32 | 600 | same | [7C7C] = (((((300 + 0) + 1100) + 1000) + **it**) + 0) | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4CC` | f32 | 15 | same | **it** > [6634] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4D0` | f32 | 10000 | same | **it** > [6624] | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4D4` | f32 | 200 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4D8` | f32 | 1000 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4DC` | f32 | 200 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4E0` | f32 | 1000 | same | [7C70] = **it** | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4E4` | f32 | 100 | same | [7C74] = ((**it** + 0) + 1000) or (**it** + 0) | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4E8` | f32 | 1000 | same | [7C74] = ((100 + 0) + **it**) or (100 + 0) | `0x03AB94` resume_rpm_threshold_with_adders |
| `0x0CC4F8` | f32 | 500 | same | **it** > [65FC] | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CC4FC` | f32 | 40 | same | **it** > [6350] | `0x03AF88` rpm_banded_count_threshold_ladder |
| `0x0CC51C` | f32 | 510 | same | 510 or **it** > [65FC] | `0x03BB6C` cut_speed_limiter_7CE1 |
| `0x0CC524` | f32 | 505 | same | 505 or **it** > [65FC] | `0x03BB6C` cut_speed_limiter_7CE1 |
| `0x0CC52C` | f32 | 1260 | same | **it** > [620C] | `0x03BB6C` cut_speed_limiter_7CE1 |
| `0x0CC530` | f32 | 10000 | same | **it** > [6624] | `0x03BB6C` cut_speed_limiter_7CE1 |
| `0x0CC534` | f32 | 168 | same | hysteresis([620C], [7CEC], **it**) = 1<br>[7CF0] = ? | `0x03BD38` boost_limit_fuel_cut |
| `0x0CC538` | f32 | 20 | same | **it** > [5E64] | `0x03C82E` gearbox_cut_amount |
| `0x0CC53C` | f32 | 0.125 | same | [7D5C] = smooth([7D58], [7D5C], **it**) | `0x03D0B8` |
| `0x0CC540` | f32 | 0.015625 | same | [7D60] = smooth([7D58], [7D60], **it**) | `0x03D0B8` |
| `0x0CC544` | f32 | 0.015625 | same | [7D64] = smooth([7D58], [7D64], **it**) | `0x03D0B8` |
| `0x0CC548` | f32 | 1 | same | [7A14] > **it** | `0x03CD4A` step_7D68_and_store |
| `0x0CC54C` | f32 | 1.05 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03D23A` step_rule_7D68 |
| `0x0CC550` | f32 | 0.95 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03D23A` step_rule_7D68 |
| `0x0CC554` | f32 | 0.000244 | same | returns max(([7D68] - **it**), 0) or min(([7D68] + [7D70]), 0.25) | `0x03D23A` step_rule_7D68 |
| `0x0CC558` | f32 | 1.05 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03CFDA` |
| `0x0CC55C` | f32 | 0.95 | same | **it** > [7D64]<br>**it** > [7D5C] | `0x03CFDA` |
| `0x0CC560` | f32 | 0.000244 | same | [7D6C] = max(([7D6C] - **it**), 0)<br>returns 0x029BA4() or max(([7D6C] - **it**), 0) | `0x03CFDA` |
| `0x0CC564` | f32 | 0.000488 | same | [7D6C] = min(([7D6C] + **it**), 0.25) | `0x03CFDA` |
| `0x0CC568` | f32 | 0.0002441 | same | [7D70] = **it** | `0x03D21A` |
| `0x0CC56C` | f32 | 0.000488 | same | [7D70] = **it** | `0x03CD00` init_7D58_block |
| `0x0CC570` | f32 | 0.46 | same | **it** > [63F8] | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CC574` | f32 | 1000 | same | **it** > [6624] | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CC578` | f32 | 2000 | same | **it** > [6624] | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CC57C` | f32 | 1500 | same | **it** > [6624] | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CC580` | f32 | 2000 | same | **it** > \|[7CC0] - [6624]\| | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CC584` | f32 | 50 | same | **it** > ([7CC4] - [65FC]) | `0x03B810` speed_signal_suspect_7CD3 |
| `0x0CC588` | f32 | 5600 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC58C` | f32 | 5100 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC590` | f32 | 4000 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC594` | f32 | 3500 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC598` | f32 | 2600 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC59C` | f32 | 1900 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC5A0` | f32 | 2600 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC5A4` | f32 | 1900 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC5A8` | f32 | 1250 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC5AC` | f32 | 1500 | same | **it** > [6624] | `0x03B8E6` cut_parked_rev_limit_7CD5 |
| `0x0CC5B0` | f32 | 0 | same | [7D04] > **it**<br>[7D04] > (**it** + 5) | `0x03C440` torque_cut_index_7D10 |
| `0x0CC5B4` | f32 | 0 | same | [7D04] > **it**<br>[7D04] > (**it** + 5) | `0x03C440` torque_cut_index_7D10 |
| `0x0CC5B8` | f32 | 0 | same | [7D04] > **it**<br>[7D04] > (**it** + 5) | `0x03C440` torque_cut_index_7D10 |
| `0x0CC5BC` | f32 | 5 | same | [7D04] > (0 + **it**)<br>[7D04] > (0 + **it**)<br>[7D04] > (0 + **it**) | `0x03C440` torque_cut_index_7D10 |
| `0x0CC5C0` | f32 | 3000 | same | **it** > [6624]<br>(**it** - 500) > [6624] | `0x03BE70` cut_throttle_fault_7CF9 |
| `0x0CC5C4` | f32 | 500 | same | (3000 - **it**) > [6624] | `0x03BE70` cut_throttle_fault_7CF9 |
| `0x0CC5C8` | f32 | 22.75 | same | **it** > [62DC] | `0x03BE70` cut_throttle_fault_7CF9 |
| `0x0CC5CC` | f32 | 1000 | same | **it** > [6624]<br>(**it** - 200) > [6624] | `0x03BE70` cut_throttle_fault_7CF9 |
| `0x0CC5D0` | f32 | 200 | same | (1000 - **it**) > [6624] | `0x03BE70` cut_throttle_fault_7CF9 |
| `0x0CC5D4` | f32 | 1000 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5D8` | f32 | 1800 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5DC` | f32 | 5000 | same | **it** > [6624]<br>(**it** - 100) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5E0` | f32 | 100 | same | (1000 - **it**) > [6624]<br>(1800 - **it**) > [6624]<br>(5000 - **it**) > [6624] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5E4` | f32 | 34.5 | same | **it** > [64D8]<br>(**it** - 13.8) > [64D8] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5E8` | f32 | 69 | same | **it** > [64D8]<br>(**it** - 13.8) > [64D8] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5EC` | f32 | 13.8 | same | (34.5 - **it**) > [64D8]<br>(69 - **it**) > [64D8] | `0x03BFA6` throttle_fault_zone |
| `0x0CC5F4` | f32 | -0.09 | same | ? > **it** | `0x03A230` misfire_count_to_flag_7C18 |
| `0x0CC5F8` | f32 | -0.009 | same | [318C] > **it** | `0x03A230` misfire_count_to_flag_7C18 |
| `0x0CC5FC` | f32 | 1 | same | [7BE4] > **it** | `0x03A350` cyl_term_event_count |
| `0x0CC600` | f32 | 1 | same | [7A14] > **it** | `0x03A350` cyl_term_event_count |
| `0x0CC604` | f32 | 1 | same | ? > **it** | `0x03A350` cyl_term_event_count |
| `0x0CC608` | f32 | 0 | same | [7C1C] = min(([7C1C] + **it**), 0)<br>returns 0x03A4FE() or min(([7C1C] + **it**), 0) | `0x03A4A8` high_load_term_7C1C_off |
| `0x0CC60C` | f32 | 0 | same | [7C1C] = max(([7C1C] - **it**), 0) | `0x03A4A8` high_load_term_7C1C_off |
| `0x0CC610` | f32 | 0 | same | [7C1C] = min(([7C1C] + 0), **it**)<br>returns 0x03A4FE() or min(([7C1C] + 0), **it**) | `0x03A4A8` high_load_term_7C1C_off |
| `0x0CC614` | f32 | 4.9 | same | **it** > [63F8] | `0x03A4FE` high_load_flag_7C20 |
| `0x0CC618` | f32 | 5 | same | **it** > [63F8] | `0x03A4FE` high_load_flag_7C20 |
| `0x0CC61C` | f32 | 300 | same | **it** > [65FC] | `0x03A4FE` high_load_flag_7C20 |
| `0x0CC620` | f32 | 301 | same | **it** > [65FC] | `0x03A4FE` high_load_flag_7C20 |
| `0x0D2970` | u8 | 0 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit_7E74 |
| `0x0D2971` | u8 | 4 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit_7E74 |
| `0x0D2972` | u8 | 3 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit_7E74 |
| `0x0D2973` | u8 | 0 | same | [7E74] = **it** | `0x03E9C8` no_spark_count_limit_7E74 |
| `0x0D2974` | u8 | 10 | same | [7F01] = **it** | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2975` | u8 | 0 | same | [7F02] = **it** | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2976` | u8 | 90 | same | **it** = 90 | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2977` | u8 | 50 | same | [7F00] >= **it** | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2978` | u8 | 3 | same | [7F00] >= **it** | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2979` | u8 | 0 | same | [7EE8] >= **it** | `0x03F00C` logged_timing_bounds |
| `0x0D297A` | u8 | 125 | same | [7EE9] >= **it** | `0x03F00C` logged_timing_bounds |
| `0x0D299B` | u8 | 0 | same | **it** = 0 | `0x03606C` ol_enrichment_update |
| `0x0D29AA` | u16 | 16 | same | [7E8E] >= **it** | `0x03EB8C` spark_off_after_key_off |
| `0x0D29F4` | f32 | 119 | same | **it** > [6350] | `0x03E8DC` spark_mode_7E88 |
| `0x0D29F8` | f32 | -25 | same | **it** > [6350] | `0x03E9C8` no_spark_count_limit_7E74 |
| `0x0D29FC` | f32 | -15 | same | **it** > [6350] | `0x03E9C8` no_spark_count_limit_7E74 |
| `0x0D2A00` | f32 | -3 | same | **it** > [6350] | `0x03E9C8` no_spark_count_limit_7E74 |
| `0x0D2A04` | f32 | 300 | same | ([895C] - **it**) > [6624] | `0x03EA0C` last_start_ok_3202 |
| `0x0D2A20` | f32 | 0 | same | **it** > [62F8] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A24` | f32 | 0 | same | **it** > [65FC] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A28` | f32 | 0 | same | **it** > [6624] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A2C` | f32 | 0 | same | **it** > [6624] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A30` | f32 | 119 | same | **it** > [6350] | `0x03F368` ignition_timing_sum_and_clamp |
| `0x0D2A48` | f32 | -5 | same | **it** > [62F4] | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2A4C` | f32 | 200 | same | **it** > [6350] | `0x03EBD8` press_timing_cap_trigger_dead |
| `0x0D2AB8` | f32 | 0 | same | **it** > [6624] | `0x03EF58` trigger_7EED |
| `0x0D2AC0` | f32 | 6000 | same | **it** > [6624] | `0x03FBBC` blend_weight_7F10 |
| `0x0D2AC4` | f32 | 6000 | same | **it** > [6624] | `0x03FBBC` blend_weight_7F10 |
| `0x0D2AC8` | f32 | 200 | same | **it** > [65FC] | `0x03FBBC` blend_weight_7F10 |
| `0x0D2ACC` | f32 | 0 | same | **it** > [65FC] | `0x03FBBC` blend_weight_7F10 |
| `0x0D2AD0` | f32 | 0.0156 | same | [7F10] = limit(([7F10] - **it**), 0 to 1) or limit(([7F10] - **it**) or 0, 0 to 1)<br>returns limit(([7F10] - **it**), 0 to 1) | `0x03FBBC` blend_weight_7F10 |
| `0x0D2AD4` | f32 | 0.0156 | same | ([7F10] + **it**)<br>limit(([7F10] - 0.0156) or 0 or ([7F10] + **it**), 0 to 1) | `0x03FBBC` blend_weight_7F10 |
| `0x0D2AD8` | f32 | 0 | same | [7F14] = min(([7F14] + **it**), [7F50]) | `0x03FCA2` closed_throttle_base_timing_7F18 |
| `0x0D2AE0` | f32 | 20 | same | [7F28] = min(([7F28] + **it**), [7F2C])<br>[7F28] = max(([7F28] - **it**), [7F2C]) | `0x03FCA2` closed_throttle_base_timing_7F18 |
| `0x0D2AE4` | f32 | 0.07 | same | [7F20] = min(table 0ADB9C, ([7F20] + **it**))<br>[7F20] = max(([7F20] - **it**), 10) | `0x03FCA2` closed_throttle_base_timing_7F18 |
| `0x0D8A6C` | u16 | 2736 | same | **it** >= -6 | `0x03EA62` |

## Cells in the list

| Cell | Project name |
|---|---|
| `[318C]` | ctl7904_centre_rec |
| `[31A4]` | iat_soak_31A4 |
| `[31AC]` | ect_soak_31AC |
| `[31B4]` |  |
| `[31BC]` | idle_balance_fuel_kept |
| `[43FC]` | rear_o2_volts_raw |
| `[5E64]` |  |
| `[5E74]` |  |
| `[620C]` | manifold_pressure |
| `[62DC]` | throttle_plate_angle |
| `[62F4]` | plate_airflow_step |
| `[62F8]` | plate_opening_above_idle_plate |
| `[6350]` | coolant_temp |
| `[6354]` | coolant_temp_70_on_fault |
| `[6364]` | intake_air_temp |
| `[63C4]` | mass_airflow_gps |
| `[63F8]` | engine_load |
| `[63FC]` | load_cell_delta |
| `[6458]` | u0_ratio_6458 |
| `[645C]` | u1_ratio_645C |
| `[64D8]` | accel_pedal |
| `[64E0]` |  |
| `[653C]` | front_o2_lambda_atm_comp |
| `[6540]` | front_o2_lambda_lag |
| `[65F0]` |  |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6634]` | rpm_change |
| `[67EC]` | passes_since_crank_67EC |
| `[6810]` | gear_estimate |
| `[6898]` | atm_pressure_current |
| `[68A0]` |  |
| `[69F4]` |  |
| `[6A22]` |  |
| `[7344]` | base_pulse_small_check |
| `[73E8]` |  |
| `[7400]` | transient_fuel_multiplier |
| `[77D8]` | post_lean_target_step_77D8 |
| `[77DC]` | cl_target_part_77DC |
| `[7800]` | cl_target_warmup_limit |
| `[798C]` | ol_enrichment |
| `[79A4]` | exhaust_temp_estimate |
| `[79A8]` | exhaust_temp_estimate_slow |
| `[79AC]` | exhaust_temp_steady |
| `[79C4]` | ol_delay_word |
| `[79F0]` | exhaust_temp_over_count |
| `[7A08]` | drive_off_enrich |
| `[7A0E]` |  |
| `[7A14]` |  |
| `[7A18]` | post_start_7A14_left |
| `[7A1C]` | post_start_calls |
| `[7A20]` | hot_coolant_enrichment |
| `[7A2C]` | hot_enrich_7A2C |
| `[7A30]` |  |
| `[7A34]` |  |
| `[7A38]` |  |
| `[7A3F]` |  |
| `[7A40]` |  |
| `[7A44]` | vapour_fuel_taken_out |
| `[7A48]` |  |
| `[7A50]` |  |
| `[7A51]` |  |
| `[7A52]` |  |
| `[7A58]` |  |
| `[7A68]` |  |
| `[7A78]` | per_cyl_addend_0 |
| `[7A7C]` |  |
| `[7A80]` |  |
| `[7A88]` | per_cyl_addend_cap_0 |
| `[7A8C]` |  |
| `[7A90]` |  |
| `[7AAC]` | prev_895C |
| `[7AB0]` | stable_895C_pass_count |
| `[7AB8]` | soak_blend_7AB8 |
| `[7AC0]` | injector_factor_part_b |
| `[7AD4]` |  |
| `[7AD8]` | ect_copy_7AD8 |
| `[7AE8]` |  |
| `[7AEC]` |  |
| `[7AF1]` |  |
| `[7AF4]` | fn382C2_x_out |
| `[7AF8]` | fn382C2_ofs |
| `[7B08]` |  |
| `[7B0C]` |  |
| `[7B10]` |  |
| `[7B14]` | fn382C2_acc_a |
| `[7B18]` |  |
| `[7B1C]` |  |
| `[7B20]` |  |
| `[7B24]` | fn382C2_acc_b |
| `[7B34]` | fn382C2_ramp |
| `[7B3A]` | fn382C2_cnt16 |
| `[7B3C]` | fn382C2_cnt8 |
| `[7B54]` |  |
| `[7B58]` |  |
| `[7B5C]` |  |
| `[7B98]` | blk7B7C_mult_M |
| `[7BA8]` | rich_target_part |
| `[7BAC]` | rich_target_part_raw |
| `[7BB2]` | rear_o2_rich_count |
| `[7BB4]` |  |
| `[7BCC]` | post_cut_fuel_term |
| `[7BD0]` | post_cut_wait |
| `[7BD8]` |  |
| `[7BDC]` | cl_target_max |
| `[7BE4]` | air_pump_fuel |
| `[7BE8]` |  |
| `[7C02]` |  |
| `[7C1C]` | high_load_term_off |
| `[7C22]` |  |
| `[7C24]` |  |
| `[7C34]` | tipin_factor_d_state |
| `[7C62]` |  |
| `[7C70]` | resume_latch_7C70 |
| `[7C74]` | resume_band_terms_7C74 |
| `[7C7C]` | resume_adder_sum_7C7C |
| `[7C80]` | ladder_alt_base_7C80 |
| `[7C82]` | counter_7C82 |
| `[7C84]` | ladder_add1_7C84 |
| `[7C86]` |  |
| `[7C88]` |  |
| `[7C8A]` |  |
| `[7C8C]` | ladder_base_count_7C8C |
| `[7CA8]` | edge_timer_count_7CA8 |
| `[7CAA]` | overrun_cut_count |
| `[7CAC]` |  |
| `[7CAE]` |  |
| `[7CB0]` | countdown_65BF_7CB0 |
| `[7CC0]` |  |
| `[7CC4]` |  |
| `[7CC8]` | speed_suspect_count |
| `[7CCA]` | parked_rev_limit_count_a |
| `[7CCC]` |  |
| `[7CCE]` |  |
| `[7CD0]` |  |
| `[7CD6]` |  |
| `[7CE6]` |  |
| `[7CE7]` |  |
| `[7CE9]` | boost_limit_cut_count |
| `[7CEC]` | boost_limit_value |
| `[7CF0]` | boost_limit_state |
| `[7D04]` | torque_cap_percent |
| `[7D0C]` |  |
| `[7D0E]` |  |
| `[7D1C]` |  |
| `[7D58]` | ratio_7D58 |
| `[7D5C]` | fuel_ratio_lag_fast |
| `[7D60]` |  |
| `[7D64]` |  |
| `[7D68]` | fn_03CD4A_out |
| `[7D6C]` |  |
| `[7D70]` |  |
| `[7D74]` |  |
| `[7D78]` |  |
| `[7D7A]` |  |
| `[7E64]` |  |
| `[7E68]` | test_pressure |
| `[7E70]` |  |
| `[7E74]` |  |
| `[7E8E]` | coils_off_count |
| `[7EE8]` |  |
| `[7EE9]` |  |
| `[7F00]` |  |
| `[7F01]` | chain2_window_counter |
| `[7F02]` |  |
| `[7F10]` | blend_weight_k |
| `[7F14]` |  |
| `[7F20]` |  |
| `[7F28]` |  |
| `[7F2C]` |  |
| `[7F50]` |  |
| `[7FBC]` | integ_7FBC |
| `[895C]` | idle_speed_target_final |
| `[89C4]` | idle_map_correction |
| `[8EAC]` | engine_off_seconds_keyon |
| `[9FA6]` | misfire_mon_pass_count_2000 |
| `[9FAA]` | misfire_mon_event_count_2000 |
| `[AC6C]` | leak_test_pressure |
