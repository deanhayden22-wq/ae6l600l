# Numbers no definition names: Timing and knock

289 single numbers read by the code at `0x040000`..`0x046FFF`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.

* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.
* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow.
* Nothing here is a recommendation to edit. No number in this list has been tried on the car.

<!-- notes -->
**What stands out**

* **The tune changed one of these numbers:** `0x0D29C4`, 0 in stock and 438 in 20.19c/e, the timing integrator's window B (item 111).
* **Knock limits outside the definition file:**
  * Knock correction (FBKC) works from 60 °C coolant (`0x0D2E08`), not at sudden load changes over 0.1 (`0x0D2E10`, `0x0D2E14`).
  * With a knock sensor fault it is fixed at -5° (`0x0D2DC4`, `0x0D2DD4`).
  * IAM or fine learning: `0x0D2EEC`..`0x0D2F08`. A change to IAM learning needs a knock advance of at least 3.8° and a learned fine correction of more than 40 % of it; IAM has its own band 0.31 to 0.69.
  * The IAM step halves on each change of direction. At 0.0625 or less (`0x0D2EE8`), or after 2 steps with IAM at its end (0 or 1) (`0x0D29A7`), fine learning takes over.
  * The fine correction cell changes only 50 rpm and 0.02 load past a border (`0x0D2F24`, `0x0D2F38`).
* **Left at the stock step sizes, and without effect:** `0x0D2F54`..`0x0D2F60` and `0x0D2F68` (0.35, 1.4, 2.8). They go to `[8290]`, which is multiplied by a table of zeros.
* **`0x0D2F64` = 2.8** is a bigger fine correction step for very strong knock. The level for it is 1000 and cannot be reached (item 411).
* **Timing test for knock** (`0x0D2DEC`..`0x0D2EB8`): nearly all zero, not in use.
* **Idle:** cylinder balance by timing is limited to -4.5° to +4° (`0x0D2CC8`, `0x0D2CCC`), under 1000 rpm and load 0.5.
<!-- notes -->

| Address | Type | Stock | 20.19c | Use | Function |
|---|---|---|---|---|---|
| `0x0CC21C` | f32 | 10000 | same | **it** > [79A8] | `0x0457F4` thresh_79A8_to_8253 |
| `0x0CC220` | f32 | 10000 | same | **it** > [79A8] | `0x0457F4` thresh_79A8_to_8253 |
| `0x0D297B` | u8 | 255 | same | **it** = -1 | `0x0410D4` clamped_integrator_7FBC |
| `0x0D297C` | u8 | 90 | same | **it** = 90 | `0x040AF6` timing_integrator_bound_factors |
| `0x0D297D` | u8 | 0 | same | **it** = -1 | `0x0410D4` clamped_integrator_7FBC |
| `0x0D297E` | u8 | 1 | same | ([801F] + 1) >= **it** | `0x0415B8` ramp_state_machine_8000 |
| `0x0D297F` | u8 | 90 | same | **it** = 90 | `0x0415B8` ramp_state_machine_8000 |
| `0x0D2980` | u8 | 1 | same | [8033] = **it** | `0x041BE4` cut_exit_retard_8028 |
| `0x0D2981` | u8 | 0 | same | [8032] = **it** | `0x041BE4` cut_exit_retard_8028 |
| `0x0D2982` | u8 | 4 | same | [5E94] >= **it** | `0x041BE4` cut_exit_retard_8028 |
| `0x0D2983` | u8 | 170 | same | **it** = -86 | `0x041E00` write_803C_requested_retard |
| `0x0D2984` | u8 | 32 | same | [807E] >= **it** | `0x04248C` tip_in_timing_factor_8068 |
| `0x0D2985` | u8 | 255 | same | [8099] = **it** | `0x042A78` idle_balance_timing_gate |
| `0x0D2986` | u8 | 38 | same | [80C0] > **it** | `0x042F48` write_80B8_learned_advance |
| `0x0D2987` | u8 | 0 | same | [80C8] >= **it** | `0x0431B0` write_80C4_one_call_term |
| `0x0D2988` | u8 | 0 | same | [80C8] > **it** | `0x0431B0` write_80C4_one_call_term |
| `0x0D2989` | u8 | 4 | same | ([81AC] + 2) >= **it** | `0x043B7C` knock_gain_range_select |
| `0x0D298A` | u8 | 55 | same | (**it** + 224) > (? + ?)<br>a cell = **it** or 0 | `0x043B7C` knock_gain_range_select |
| `0x0D298B` | u8 | 255 | same | **it** = 0 | `0x043782` knock_detector |
| `0x0D2994` | u8 | 255 | same | **it** = -1<br>[81B1] = ? | `0x043B7C` knock_gain_range_select |
| `0x0D2995` | u8 | 0 | same | [822C] >= **it** | `0x04438C` fbkc_update_81F0 |
| `0x0D2996` | u8 | 0 | same | [822B] >= **it** | `0x044834` knock_probe_window_count |
| `0x0D2997` | u8 | 90 | same | **it** = 90 | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D2998` | u8 | 38 | same | [822C] >= **it** | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D2999` | u8 | 63 | same | [8249] >= **it** | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D299A` | u8 | 0 | same | **it** = 90 | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D299B` | u8 | 0 | same | **it** = 0 | `0x044E04` knock_probe_mode_select |
| `0x0D299C` | u8 | 35 | same | ? >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D299D` | u8 | 0 | same | [822F] >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D299E` | u8 | 0 | same | [8230] >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D299F` | u8 | 255 | same | ? >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D29A0` | u8 | 0 | same | [822E] >= **it** | `0x044E04` knock_probe_mode_select |
| `0x0D29A1` | u8 | 0 | same | [8231] >= **it** | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D29A2` | u8 | 13 | same | [822C] >= **it** | `0x0455E6` knock_probe_holdoff_8236 |
| `0x0D29A3` | u8 | 255 | same | [8232] = **it** | `0x045670` knock_probe_ramp_821C |
| `0x0D29A4` | u8 | 255 | same | [8232] = **it** | `0x045670` knock_probe_ramp_821C |
| `0x0D29A5` | u8 | 0 | same | **it** = -86 | `0x045BBC` knock_probe_iam_trigger |
| `0x0D29A6` | u8 | 0 | same | [822A] >= **it** | `0x045BBC` knock_probe_iam_trigger |
| `0x0D29A7` | u8 | 2 | same | [8276] >= **it** | `0x045F68` |
| `0x0D29A8` | u8 | 4 | same | [8299] >= **it** | `0x04687A` flkc_raised_cell_count |
| `0x0D29B4` | u16 | 0 | same | [67EC] > **it** | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D29B6` | u16 | 375 | same | [67EC] >= **it** | `0x0410D4` clamped_integrator_7FBC |
| `0x0D29B8` | u16 | 0 | same | [67EC] >= **it** | `0x0410D4` clamped_integrator_7FBC |
| `0x0D29BA` | u16 | 0 | same | [67EC] >= **it** | `0x0410D4` clamped_integrator_7FBC |
| `0x0D29BC` | u16 | 65535 | same | [67EC] >= **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29BE` | u16 | 0 | same | [7FF8] > **it**<br>[7FFC] > **it**<br>[7FE4] > **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29C0` | u16 | 0 | same | [7FE6] > **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29C2` | u16 | 0 | same | [7FE8] >= **it** | `0x040A9C` flag_7FDC_writer |
| `0x0D29C4` | u16 | 0 | **438** | [7FEA] >= **it** | `0x040A9C` flag_7FDC_writer |
| `0x0D29C6` | u16 | 65535 | same | [67EC] >= **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D29C8` | u16 | 0 | same | [802E] >= **it** | `0x041A7E` mode_machine_8024 |
| `0x0D29CA` | u16 | 0 | same | [8030] >= **it** | `0x041A7E` mode_machine_8024 |
| `0x0D29CC` | u16 | 125 | same | [8048] >= **it** | `0x041E00` write_803C_requested_retard |
| `0x0D29CE` | u16 | 88 | same | [807A] > **it**<br>**it** = -1 | `0x041EEE` tipin_pull_window_8075 |
| `0x0D29D0` | u16 | 0 | same | [807C] > **it** | `0x041EEE` tipin_pull_window_8075 |
| `0x0D29D2` | u16 | 38 | same | **it** = -1<br>[5E74] >= **it** | `0x041EEE` tipin_pull_window_8075 |
| `0x0D29D4` | u16 | 88 | same | [7F60] > **it**<br>(? + 1) = 1<br>[8078] >= **it** | `0x04004A` base_timing_map_blend<br>`0x042368` enable_bit_owner |
| `0x0D29D6` | u16 | 25 | same | [8076] >= **it** | `0x042368` enable_bit_owner |
| `0x0D29D8` | u16 | 625 | same | [80AC] > **it** | `0x042A78` idle_balance_timing_gate |
| `0x0D29DA` | u16 | 0 | same | [80D8] >= **it** | `0x04322A` timing_80C4_request_reset |
| `0x0D29DC` | u16 | 250 | same | [67EC] >= **it** | `0x043782` knock_detector |
| `0x0D29E0` | u16 | 13 | same | [8240] > **it** | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D29E2` | u16 | 255 | same | ([8242] + 1) >= **it**<br>([8244] + 1) >= **it** | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D29E4` | u16 | 65535 | same | [8226] >= **it** | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D29E6` | u16 | 255 | same | [8246] >= **it** | `0x045354` knock_probe_ramp_8208 |
| `0x0D29E8` | u16 | 200 | same | [8226] >= **it** or 200 | `0x045354` knock_probe_ramp_8208 |
| `0x0D29EA` | u16 | 200 | same | [8226] >= 200 or **it** | `0x045354` knock_probe_ramp_8208 |
| `0x0D29EC` | u16 | 0 | same | ? >= **it** | `0x045354` knock_probe_ramp_8208 |
| `0x0D29F0` | u16 | 0 | same | [8296] >= **it** | `0x0469A4` flag_82A1_update |
| `0x0D2B20` | f32 | 0 | same | ([895C] + **it**) > [6624] | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B28` | f32 | 2300 | same | [6624] > **it** | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B2C` | f32 | 14 | same | **it** > [65FC] | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B30` | f32 | 20 | same | **it** > [65FC] | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B34` | f32 | 300 | same | [6624] > **it** | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B38` | f32 | 400 | same | [6624] > **it** | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B3C` | f32 | 195 | same | ([7F88] + **it**) > [7F84] | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B40` | f32 | -200 | same | [7F84] > **it** | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B44` | f32 | -199 | same | [7F84] > **it** | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B48` | f32 | 2000 | same | **it** > [7F90] | `0x040528` idle_ign_offset_7F74_calc |
| `0x0D2B4C` | f32 | 510 | same | **it** > [65FC] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B50` | f32 | 100 | same | ([895C] + **it**) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B54` | f32 | 4.68 | same | **it** > [6634] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B58` | f32 | 0 | same | ([895C] + **it**) or ([895C] + **it** or 0) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B5C` | f32 | 0 | same | ([895C] + 0) or ([895C] + 0 or **it**) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B60` | f32 | -100 | same | ([895C] + **it**) or ([895C] + **it** or -100) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B64` | f32 | -100 | same | ([895C] + -100) or ([895C] + -100 or **it**) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B7C` | f32 | 7000 | same | ([895C] + **it**) or ([895C] + **it** or 7000) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B80` | f32 | 7000 | same | ([895C] + 7000) or ([895C] + 7000 or **it**) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2B84` | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B88` | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B8C` | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B90` | f32 | 1 | same | [7FB0] = smooth([7FB4], [7FB0], **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2B9C` | f32 | 0 | same | [7FC0] = ((((([7FB8] * [7FB0]) * [7FC4]) * [7FD4]) * 0.01) * **it**) | `0x041030` clamp_bound_7FC0_writer |
| `0x0D2BA0` | f32 | -300 | same | ([895C] + -200) or ([895C] + -200 or **it**) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BA4` | f32 | -100 | same | ([895C] + -100) or ([895C] + -100 or **it**) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BA8` | f32 | 510 | same | **it** > [65FC] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BAC` | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BB0` | f32 | 0.7 | same | ([7FBC] - **it**) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BB4` | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BB8` | f32 | 1 | same | ([7FBC] - **it**)<br>limit(([7FBC] - 1) or ([7FBC] - **it**), 0 to [7FC0]) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BBC` | f32 | -200 | same | ([895C] + **it**) or ([895C] + **it** or -300) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BC0` | f32 | -100 | same | ([895C] + **it**) or ([895C] + **it** or -100) > [6624] | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BC4` | f32 | 1 | same | [7FBC] = limit(([7FBC] - **it**), 0 to [7FC0]) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BC8` | f32 | 0.7 | same | ([7FBC] - **it**) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BCC` | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BD0` | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BD4` | f32 | 0.015 | same | ([7FBC] - **it**) | `0x0410D4` clamped_integrator_7FBC |
| `0x0D2BDC` | f32 | -160 | same | [7FC8] = ([6210] - **it**) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BE0` | f32 | 1 | same | [7FCC] = max(smooth([7FC8], [7FCC], **it**), 0) | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BE4` | f32 | -1000 | same | [7FC8] > **it** | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BE8` | f32 | 1 | same | [7FD4] = smooth([7FD0], [7FD4], **it**)<br>returns smooth([7FD0], [7FD4], **it**) or table 0ADDCC | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BEC` | f32 | 1000 | same | **it** > [65FC] | `0x040AF6` timing_integrator_bound_factors |
| `0x0D2BF0` | f32 | 4 | same | **it** > [65FC] | `0x0415B8` ramp_state_machine_8000 |
| `0x0D2BF4` | f32 | 0.7 | same | ([8004] + **it**)<br>min(([8004] + **it**), ((([8018] * table 0AE488) * table 0ADDE0) * [8008])) | `0x0415B8` ramp_state_machine_8000 |
| `0x0D2BF8` | f32 | 0.02 | same | ([8004] - 0.02 or **it**)<br>max(([8004] - 0.02) or ([8004] - 0.02 or **it**), 0) | `0x0415B8` ramp_state_machine_8000 |
| `0x0D2BFC` | f32 | 0.7 | same | ([8004] + **it**)<br>min(([8004] + **it**), (([8018] * table 0AE4DC) * table 0ADDF4)) | `0x0415B8` ramp_state_machine_8000 |
| `0x0D2C00` | f32 | 0.02 | same | ([8004] - **it** or 0.02)<br>max(([8004] - **it**) or ([8004] - **it** or 0.02), 0) | `0x0415B8` ramp_state_machine_8000 |
| `0x0D2C04` | f32 | 0.003 | same | [800C] = max(([800C] - **it**), [8010]) | `0x0418AC` |
| `0x0D2C08` | f32 | -20 | same | **it** > [6634] | `0x041BE4` cut_exit_retard_8028 |
| `0x0D2C0C` | f32 | 0 | same | **it** > [6624] | `0x041BE4` cut_exit_retard_8028 |
| `0x0D2C10` | f32 | 0.7 | same | [8020] = min((([8020] + **it**) * 1), 0) | `0x041BE4` cut_exit_retard_8028 |
| `0x0D2C14` | f32 | 1 | same | [8020] = min((([8020] + 0.7) * **it**), 0) | `0x041BE4` cut_exit_retard_8028 |
| `0x0D2C18` | f32 | 200 | same | [6350] > **it** | `0x041A02` mode_gate_802C |
| `0x0D2C1C` | f32 | 0 | same | **it** > [63F8] | `0x041A02` mode_gate_802C |
| `0x0D2C20` | f32 | 0 | same | **it** > [6624] | `0x041A02` mode_gate_802C |
| `0x0D2C24` | f32 | 0 | same | **it** > [43FC] | `0x041A7E` mode_machine_8024 |
| `0x0D2C28` | f32 | 0 | same | [8024] = **it** | `0x041A7E` mode_machine_8024 |
| `0x0D2C2C` | f32 | 600 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C30` | f32 | 600 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C34` | f32 | 6000 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C38` | f32 | 6000 | same | **it** > [6624] | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C3C` | f32 | 2 | same | hysteresis([65FC], 4, (4 - **it**)) = 1 | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C40` | f32 | 2 | same | hysteresis([65FC], 4, (4 - **it**)) = 1 | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C44` | f32 | 4 | same | hysteresis([65FC], **it**, (**it** - 2)) = 1 | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C48` | f32 | 4 | same | hysteresis([65FC], **it**, (**it** - 2)) = 1 | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C4C` | f32 | 200 | same | [65FC] > **it** | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C50` | f32 | 200 | same | [65FC] > **it** | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C54` | f32 | 40 | same | **it** > [6350] | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C58` | f32 | 0 | same | **it** > [6350] | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C5C` | f32 | 1.25 | same | [73E8] > **it** | `0x041EEE` tipin_pull_window_8075 |
| `0x0D2C60` | f32 | 0.537 | same | hysteresis([62F4], 1.56, (1.56 - **it**)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C64` | f32 | 0.537 | same | hysteresis([62F4], 1.56, (1.56 - **it**)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C68` | f32 | 1.56 | same | hysteresis([62F4], **it**, (**it** - 0.537)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C6C` | f32 | 1.56 | same | hysteresis([62F4], **it**, (**it** - 0.537)) = 1 | `0x042368` enable_bit_owner |
| `0x0D2C70` | f32 | 3000 | same | **it** > [8050] | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C74` | f32 | 0.4 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C78` | f32 | 0.2 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C7C` | f32 | 0.2 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C80` | f32 | 0.2 | same | [8058] = **it** | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C84` | f32 | 20 | same | (([804C] + [8054]) - **it**) > [6624]<br>hysteresis([6624], ([804C] + [8054]), **it**) = 1 | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C88` | f32 | 50 | same | [8054] = **it** | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C8C` | f32 | 22 | same | [8054] = **it** | `0x04209A` tipin_pull_speed_lag_804C |
| `0x0D2C90` | f32 | 0 | same | [805C] = **it** | `0x042506` tip_in_pull_run |
| `0x0D2C94` | f32 | 3000 | same | **it** > [6624] | `0x042506` tip_in_pull_run |
| `0x0D2C98` | f32 | 1 | same | [8068] = **it** or 1 | `0x04248C` tip_in_timing_factor_8068 |
| `0x0D2C9C` | f32 | 1 | same | [8068] = 1 or **it** | `0x04248C` tip_in_timing_factor_8068 |
| `0x0D2CA0` | f32 | 1 | same | [8068] = **it** or 1 | `0x04248C` tip_in_timing_factor_8068 |
| `0x0D2CA4` | f32 | 1 | same | [8068] = 1 or **it** | `0x04248C` tip_in_timing_factor_8068 |
| `0x0D2CA8` | f32 | 0 | same | [8084] = **it** | `0x042A32` |
| `0x0D2CAC` | f32 | 10 | same | [8084] = max(([8084] - **it**), 0) | `0x042A32` |
| `0x0D2CB0` | f32 | 850 | same | **it** > [6624] | `0x042A78` idle_balance_timing_gate |
| `0x0D2CB4` | f32 | 300 | same | **it** > \|[895C] - [6624]\| | `0x042A78` idle_balance_timing_gate |
| `0x0D2CB8` | f32 | 75 | same | **it** > [6350] | `0x042A78` idle_balance_timing_gate |
| `0x0D2CBC` | f32 | 0.75 | same | a cell = (? * **it**) | `0x042B90` idle_balance_timing_trims |
| `0x0D2CC0` | f32 | 1000 | same | **it** > [6624] | `0x042D20` idle_balance_timing_start_8098 |
| `0x0D2CC4` | f32 | 0.5 | same | **it** > [63F8] | `0x042D20` idle_balance_timing_start_8098 |
| `0x0D2CC8` | f32 | -4.5 | same | [8088] = limit([320C], **it** to 4) | `0x042D54` write_8088_idle_trims |
| `0x0D2CCC` | f32 | 4 | same | [8088] = limit([320C], -4.5 to **it**) | `0x042D54` write_8088_idle_trims |
| `0x0D2CD0` | f32 | 0.5 | same | [80B4] = max(([80B4] - **it**), table 0AE514)<br>returns max(([80B4] - **it**), table 0AE514) | `0x042ED8` term_80B4_42ED8 |
| `0x0D2CD4` | f32 | 0.01 | same | ([80B4] + **it**)<br>min(([80B4] + **it**), 0) | `0x042ED8` term_80B4_42ED8 |
| `0x0D2CDC` | f32 | 1 | same | min(([80B8] + **it**), (min(([8258] - [8260]), 1) + [80BC]))<br>([80B8] + **it**) | `0x042F48` write_80B8_learned_advance |
| `0x0D2CE0` | f32 | 0.1 | same | [322C] = limit(max(([80B8] - **it**), 0), 0 to 3)<br>[80B8] = max(([80B8] - **it**), 0) or [322C] | `0x042F48` write_80B8_learned_advance |
| `0x0D2CE4` | f32 | 0.1 | same | max(([80B8] - **it**), 0)<br>([80B8] - **it**) | `0x042F48` write_80B8_learned_advance |
| `0x0D2CE8` | f32 | 0 | same | [322C] = limit(max(([80B8] - 0.1), 0), **it** to 3) | `0x042F48` write_80B8_learned_advance |
| `0x0D2CEC` | f32 | 3 | same | [322C] = limit(max(([80B8] - 0.1), 0), 0 to **it**) | `0x042F48` write_80B8_learned_advance |
| `0x0D2CF0` | f32 | 0.5 | same | [322C] = **it** | `0x04304A` kept_322C_reset |
| `0x0D2CF8` | f32 | 0 | same | **it** > [62F4] | `0x0430DC` write_80C9_arm_byte |
| `0x0D2CFC` | f32 | 0 | same | **it** > [64E0] | `0x0430DC` write_80C9_arm_byte |
| `0x0D2D00` | f32 | 200 | same | **it** > [6350] | `0x0430DC` write_80C9_arm_byte |
| `0x0D2D04` | f32 | 0 | same | [6624] > **it** | `0x0430DC` write_80C9_arm_byte |
| `0x0D2D08` | f32 | 0 | same | **it** > [62DC] | `0x0430DC` write_80C9_arm_byte |
| `0x0D2D0C` | f32 | 0 | same | **it** > [63F8] | `0x0430DC` write_80C9_arm_byte |
| `0x0D2D10` | f32 | 0 | same | [80C4] = min(([80C4] + **it**), 0)<br>returns min(([80C4] + **it**), 0) or table 0AE530 | `0x0431B0` write_80C4_one_call_term |
| `0x0D2D14` | f32 | -0.5 | same | [80DC] = limit(([80E0] + (? - ?) * -0.02), **it** to 0.5)<br>returns limit(([80E0] + (? - ?) * -0.02), **it** to 0.5) | `0x043368` write_80DC_speed_change_term |
| `0x0D2D18` | f32 | 0.5 | same | [80DC] = limit(([80E0] + (? - ?) * -0.02), -0.5 to **it**)<br>returns limit(([80E0] + (? - ?) * -0.02), -0.5 to **it**) | `0x043368` write_80DC_speed_change_term |
| `0x0D2D1C` | f32 | -0.02 | same | [80DC] = limit(([80E0] + (? - ?) * **it**), -0.5 to 0.5)<br>returns limit(([80E0] + (? - ?) * **it**), -0.5 to 0.5) | `0x043368` write_80DC_speed_change_term |
| `0x0D2D20` | f32 | 100 | same | **it** > [62F8] | `0x04346E` low_pulse_timing_count_80EC |
| `0x0D2D24` | f32 | 0 | same | **it** > [65FC] | `0x04346E` low_pulse_timing_count_80EC |
| `0x0D2D30` | f32 | 0 | same | [80E8] = max(([80E8] - **it**), 0)<br>returns max(([80E8] - **it**), 0) | `0x0434F2` |
| `0x0D2D34` | f32 | 0 | same | [80E8] = **it** | `0x0434F2` |
| `0x0D2D48` | f32 | 0 | same | [80F0] = (**it** * [80F4]) or 0 | `0x04359C` write_80F0_per_gear_term |
| `0x0D2D4C` | f32 | 20 | same | [8124] = **it** | `0x043FE0` knock_estimator_reset |
| `0x0D2D50` | f32 | 35 | same | [8128] = **it** | `0x043FE0` knock_estimator_reset |
| `0x0D2D54` | f32 | 12799.8 | same | **it** > [6624] | `0x043B7C` knock_gain_range_select |
| `0x0D2D58` | f32 | 12799.8 | same | **it** > [6624] | `0x043B7C` knock_gain_range_select |
| `0x0D2D5C` | f32 | 3.6 | same | [812C] = **it** | `0x043FE0` knock_estimator_reset |
| `0x0D2D60` | f32 | 80 | same | **it** > [8108] | `0x043D68` knock_gain_set |
| `0x0D2D64` | f32 | 100 | same | **it** > [810C] | `0x043D68` knock_gain_set |
| `0x0D2D68` | f32 | 0.25 | same | [80FC] = 0.0625 or **it** | `0x043D68` knock_gain_set |
| `0x0D2D6C` | f32 | 0.0625 | same | [80FC] = **it** or 0.25 | `0x043D68` knock_gain_set |
| `0x0D2D70` | f32 | 0.0625 | same | [8104] = 0.02 or **it** | `0x043D68` knock_gain_set |
| `0x0D2D74` | f32 | 0.02 | same | [8104] = **it** or 0.0625 | `0x043D68` knock_gain_set |
| `0x0D2D78` | f32 | 100 | same | **it** > [810C] | `0x043D68` knock_gain_set |
| `0x0D2D7C` | f32 | 0.125 | same | [8100] = min(((limit((([81C4] * [810C]) / 150), [81C0] to 1) * [81C8]) * [81CC]), **it**) | `0x043D68` knock_gain_set |
| `0x0D2D80` | f32 | 150 | same | [8100] = min(((limit((([81C4] * [810C]) / **it**), [81C0] to 1) * [81C8]) * [81CC]), 0.125) | `0x043D68` knock_gain_set |
| `0x0D2D84` | f32 | 8 | same | a cell = limit((? + -([8144] * [8100]) * (1 + 1)), table 0AE290 to (? + **it**)) | `0x043782` knock_detector |
| `0x0D2D88` | f32 | 50 | same | **it** > ([8148] + [812C] * [8150])<br>**it** > ([8148] + ([8130] * [812C]) * [8150])<br>[8154] = **it** or 359 or ([8148] + [812C] * [8150]) | `0x043782` knock_detector |
| `0x0D2D8C` | f32 | 359 | same | ([8148] + [812C] * [8150]) > **it**<br>[8154] = 50 or **it** or ([8148] + [812C] * [8150]) | `0x043782` knock_detector |
| `0x0D2D90` | f32 | 1000 | same | ([8148] + ([8130] * [812C]) * [8150]) > **it**<br>[8158] = 50 or **it** or ([8148] + ([8130] * [812C]) * [8150]) | `0x043782` knock_detector |
| `0x0D2D94` | f32 | 2 | same | a cell = (([8154] + [8150] * **it**) - ?) | `0x043782` knock_detector |
| `0x0D2DBC` | f32 | 2 | same | [653C] > **it** | `0x04438C` fbkc_update_81F0 |
| `0x0D2DC0` | f32 | 0.35 | same | [81F0] = min(([81F0] + **it**), 0) | `0x04438C` fbkc_update_81F0 |
| `0x0D2DC4` | f32 | -5 | same | [81F0] = **it** | `0x04438C` fbkc_update_81F0 |
| `0x0D2DD4` | f32 | -5 | same | [81F0] = **it** | `0x04438C` fbkc_update_81F0 |
| `0x0D2DDC` | f32 | 1.4 | same | max(([81F0] - 0 or **it**), -11.8)<br>([81F0] - 0 or **it**) | `0x04438C` fbkc_update_81F0 |
| `0x0D2DE0` | f32 | 0 | same | 0 > ([81F0] + **it**)<br>[81F0] = 0 or ([81F0] + **it**) | `0x04438C` fbkc_update_81F0 |
| `0x0D2DE4` | f32 | 0 | same | [81F0] = max(([81F0] - **it**), -11.8) | `0x04438C` fbkc_update_81F0 |
| `0x0D2DE8` | f32 | 0 | same | [81F0] = max(([81F0] - **it**), -11.8) | `0x04438C` fbkc_update_81F0 |
| `0x0D2DEC` | f32 | 0 | same | **it** > [6624] | `0x044834` knock_probe_window_count |
| `0x0D2DF0` | f32 | 0 | same | **it** > [6624] | `0x044834` knock_probe_window_count |
| `0x0D2DF4` | f32 | 0 | same | **it** > [63F8] | `0x044834` knock_probe_window_count |
| `0x0D2DF8` | f32 | 0 | same | **it** > [63F8] | `0x044834` knock_probe_window_count |
| `0x0D2DFC` | f32 | 0 | same | **it** > [81F8] | `0x044834` knock_probe_window_count |
| `0x0D2E00` | f32 | 0 | same | **it** > [81F8] | `0x044834` knock_probe_window_count |
| `0x0D2E04` | f32 | 0 | same | **it** > [8258] | `0x044834` knock_probe_window_count |
| `0x0D2E08` | f32 | 60 | same | **it** > [6350] | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D2E0C` | f32 | 0 | same | **it** > ? | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D2E10` | f32 | -0.1 | same | **it** > [81F8] | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D2E14` | f32 | 0.1 | same | **it** > [81F8] | `0x0448F4` fbkc_step_enable_8234 |
| `0x0D2E18` | f32 | 0.03125 | same | [81F4] = smooth([63F8], [81F4], **it**)<br>returns smooth([63F8], [81F4], **it**) | `0x044DB0` load_lag_and_delta |
| `0x0D2E1C` | f32 | -40 | same | **it** > [6350] | `0x044E04` knock_probe_mode_select |
| `0x0D2E20` | f32 | -39 | same | **it** > [6350] | `0x044E04` knock_probe_mode_select |
| `0x0D2E24` | f32 | 119 | same | **it** > [8210] | `0x044E04` knock_probe_mode_select |
| `0x0D2E28` | f32 | 120 | same | **it** > [8210] | `0x044E04` knock_probe_mode_select |
| `0x0D2E2C` | f32 | 900 | same | **it** > [6898]<br>(**it** + (1 + 1)) > [6898] | `0x044E04` knock_probe_mode_select |
| `0x0D2E30` | f32 | 0 | same | **it** > [3234] | `0x044E04` knock_probe_mode_select |
| `0x0D2E34` | f32 | 0 | same | **it** > ? | `0x044E04` knock_probe_mode_select |
| `0x0D2E38` | f32 | -20 | same | **it** > ? | `0x044E04` knock_probe_mode_select |
| `0x0D2E3C` | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E40` | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E44` | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E48` | f32 | 0 | same | ? > **it** | `0x044E04` knock_probe_mode_select |
| `0x0D2E4C` | f32 | 8000 | same | **it** > [6624] | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E50` | f32 | 8100 | same | **it** > [6624] | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E54` | f32 | 3.8 | same | **it** > [63F8] | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E58` | f32 | 3.9 | same | **it** > [63F8] | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E5C` | f32 | 9 | same | **it** > [826C] | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E60` | f32 | 38 | same | **it** > [6364]<br>(**it** - 3) > [6364] | `0x0450AE` knock_probe_ramp_8214<br>`0x045572` knock_probe_iat_ramp |
| `0x0D2E64` | f32 | 950 | same | **it** > [620C] | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E68` | f32 | 0 | same | **it** > [825C] | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E6C` | f32 | 0 | same | [8214] = min(([8214] + **it**), 1)<br>returns min(([8214] + **it**), 1) or max(([8214] - 0), 0) | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E70` | f32 | 0 | same | [8214] = max(([8214] - **it**), 0)<br>returns min(([8214] + 0), 1) or max(([8214] - **it**), 0) | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E74` | f32 | 0 | same | [8214] = max(([8214] - **it**), 0) | `0x0450AE` knock_probe_ramp_8214 |
| `0x0D2E78` | f32 | 85 | same | **it** > [8584] | `0x04530A` knock_probe_pedal_counter |
| `0x0D2E7C` | f32 | 0 | same | **it** > [8268] | `0x045354` knock_probe_ramp_8208 |
| `0x0D2E80` | f32 | 0 | same | (**it** + 0) > [8208]<br>[8208] = max(([8208] - **it**), 0)<br>returns table 0AE120 or max(([8208] - **it**), 0) | `0x045354` knock_probe_ramp_8208 |
| `0x0D2E84` | f32 | 0 | same | (0 + **it**) > [8208] | `0x045354` knock_probe_ramp_8208 |
| `0x0D2E88` | f32 | 0 | same | [8204] > **it** | `0x045354` knock_probe_ramp_8208 |
| `0x0D2E8C` | f32 | 6000 | same | **it** > [820C] | `0x045354` knock_probe_ramp_8208 |
| `0x0D2E90` | f32 | 0 | same | [8208] = min(([8208] + **it**), 1) | `0x045354` knock_probe_ramp_8208 |
| `0x0D2E94` | f32 | 3 | same | (38 - **it**) > [6364] | `0x045572` knock_probe_iat_ramp |
| `0x0D2E98` | f32 | 0 | same | [8218] = max(([8218] - **it**), 0)<br>[8218] = min(([8218] + **it**), 1)<br>returns max(([8218] - **it**), 0) or min(([8218] + **it**), 1) | `0x045572` knock_probe_iat_ramp |
| `0x0D2E9C` | f32 | 1000 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_8236 |
| `0x0D2EA0` | f32 | 1050 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_8236 |
| `0x0D2EA4` | f32 | 7000 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_8236 |
| `0x0D2EA8` | f32 | 7200 | same | **it** > [6624] | `0x0455E6` knock_probe_holdoff_8236 |
| `0x0D2EAC` | f32 | -0.1 | same | **it** > [81F8] | `0x0455E6` knock_probe_holdoff_8236 |
| `0x0D2EB0` | f32 | 1 | same | **it** > [81F8] | `0x0455E6` knock_probe_holdoff_8236 |
| `0x0D2EB4` | f32 | 0 | same | [8220] = **it** | `0x045670` knock_probe_ramp_821C |
| `0x0D2EB8` | f32 | 0 | same | [8220] = **it** | `0x045670` knock_probe_ramp_821C |
| `0x0D2EE8` | f32 | 0.0625 | same | [323C] > **it** | `0x045F68` |
| `0x0D2EEC` | f32 | 3.8 | same | **it** > [8258] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EF0` | f32 | 3.8 | same | **it** > [828C] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EF4` | f32 | -3.8 | same | [828C] > **it** | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EF8` | f32 | 0.35 | same | **it** > [3234] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2EFC` | f32 | 0.31 | same | **it** > [3234] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F00` | f32 | 0.69 | same | [3234] > **it** | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F04` | f32 | 0.4 | same | ([8258] * **it**) > [828C] | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F08` | f32 | -0.4 | same | [828C] > ([8258] * **it**) | `0x045DF8` knock_back_to_iam_learning |
| `0x0D2F24` | f32 | 50 | same | (? - **it**) > [6624] | `0x0461D2` flkc_cell_pick |
| `0x0D2F38` | f32 | 0.02 | same | (? - **it**) > [63F8] | `0x0461D2` flkc_cell_pick |
| `0x0D2F3C` | f32 | 0.02 | same | [828C] = smooth(min(?, 0), [828C], **it**) or min(?, 0)<br>returns smooth(min(?, 0), [828C], **it**) or min(?, 0) | `0x046296` |
| `0x0D2F40` | f32 | 100 | same | **it** > [8258] | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F54` | f32 | 0.35 | same | [8290] = **it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F58` | f32 | 0.35 | same | [8290] = **it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F5C` | f32 | 1.4 | same | [8290] = -**it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F60` | f32 | 1.4 | same | [8290] = -**it** | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F64` | f32 | 2.8 | same | a cell = limit((? - **it**), -15 to 8) | `0x0463BA` flkc_step_up_or_down |
| `0x0D2F68` | f32 | 2.8 | same | [8290] = -**it** | `0x0463BA` flkc_step_up_or_down |

## Cells in the list

| Cell | Project name |
|---|---|
| `[320C]` | idle_balance_timing_kept |
| `[322C]` | kept_advance_322C |
| `[3234]` | iam |
| `[323C]` | iam_step_size |
| `[43FC]` | rear_o2_volts_raw |
| `[5E74]` |  |
| `[5E94]` | gearbox_torque_request |
| `[620C]` | manifold_pressure |
| `[6210]` | manifold_pressure_minus_outside |
| `[62DC]` | throttle_plate_angle |
| `[62F4]` | plate_airflow_step |
| `[62F8]` | plate_opening_above_idle_plate |
| `[6350]` | coolant_temp |
| `[6364]` | intake_air_temp |
| `[63F8]` | engine_load |
| `[64E0]` |  |
| `[653C]` | front_o2_lambda_atm_comp |
| `[65FC]` | vehicle_speed_kmh |
| `[6624]` | rpm |
| `[6634]` | rpm_change |
| `[67EC]` | passes_since_crank_67EC |
| `[6898]` | atm_pressure_current |
| `[73E8]` |  |
| `[79A8]` | exhaust_temp_estimate_slow |
| `[7F60]` | calls_since_8075_bit1_rose |
| `[7F84]` | rpm_minus_idle_target_7F84 |
| `[7F88]` | idle_ign_low_band_7F88 |
| `[7F90]` |  |
| `[7FB0]` | bound_factor_7FB0 |
| `[7FB4]` | bound_sel_7FB4 |
| `[7FB8]` | bound_taper_7FB8 |
| `[7FBC]` | integ_7FBC |
| `[7FC0]` | integ_7FBC_hi |
| `[7FC4]` |  |
| `[7FC8]` |  |
| `[7FCC]` |  |
| `[7FD0]` |  |
| `[7FD4]` | bound_factor_7FD4 |
| `[7FE4]` |  |
| `[7FE6]` | count_7FE6 |
| `[7FE8]` |  |
| `[7FEA]` | winB_count_7FEA |
| `[7FF8]` |  |
| `[7FFC]` |  |
| `[8004]` | ramp_state_8004 |
| `[8008]` | ramp_gain_8008 |
| `[800C]` |  |
| `[8010]` |  |
| `[8018]` |  |
| `[801F]` | ramp_counter |
| `[8020]` | cut_exit_retard_state |
| `[8024]` | cut_exit_timing_limit_8024 |
| `[802E]` |  |
| `[8030]` |  |
| `[8032]` | cut_exit_count_a |
| `[8033]` | cut_exit_count_b |
| `[8048]` |  |
| `[804C]` | engine_speed_lagged |
| `[8050]` |  |
| `[8054]` |  |
| `[8058]` |  |
| `[805C]` | timing_term_805C |
| `[8068]` | tip_in_factor_8068 |
| `[8076]` |  |
| `[8078]` |  |
| `[807A]` |  |
| `[807C]` |  |
| `[807E]` |  |
| `[8084]` |  |
| `[8088]` |  |
| `[8099]` |  |
| `[80AC]` | boot2_commands_open |
| `[80B4]` | term_80B4_80B4 |
| `[80B8]` | timing_learned_advance_term |
| `[80BC]` |  |
| `[80C0]` | low_target_calls |
| `[80C4]` | timing_term_80C4 |
| `[80C8]` | calls_since_80C9_rise |
| `[80D8]` |  |
| `[80DC]` | timing_addend_speed_deviation |
| `[80E0]` | trend_term_0AE260_of_6650 |
| `[80E8]` |  |
| `[80F0]` | timing_per_gear_term |
| `[80F4]` |  |
| `[80FC]` | knock_offset_gain |
| `[8100]` | knock_spread_gain |
| `[8104]` | knock_level_lag_k |
| `[8108]` | knock_rpm_delta_1 |
| `[810C]` | knock_rpm_delta_5 |
| `[8124]` | knock_window_a |
| `[8128]` | knock_window_b |
| `[812C]` | knock_k |
| `[8130]` | knock_k_second |
| `[8144]` | knock_offset_step |
| `[8148]` | knock_baseline_now |
| `[8150]` | knock_spread_now |
| `[8154]` | knock_threshold |
| `[8158]` | knock_threshold_second |
| `[81AC]` | knock_slot |
| `[81B1]` |  |
| `[81C0]` |  |
| `[81C4]` |  |
| `[81C8]` |  |
| `[81CC]` |  |
| `[81F0]` | fbkc |
| `[81F4]` | load_lag |
| `[81F8]` | load_minus_lag |
| `[8204]` | knock_probe_table_8204 |
| `[8208]` | knock_probe_ramp_8208 |
| `[820C]` | knock_probe_pedal_rpm |
| `[8210]` | lowest_iat |
| `[8214]` | knock_probe_weight |
| `[8218]` | knock_probe_iat_ramp_val |
| `[8220]` | knock_probe_ramp_step |
| `[8226]` | knock_probe_pedal_count |
| `[822A]` | knock_probe_count_822A |
| `[822B]` | knock_probe_count_822B |
| `[822C]` | cnt_since_79C8 |
| `[822E]` | knock_probe_up_count |
| `[822F]` | knock_probe_down_count |
| `[8230]` | knock_probe_reset_count |
| `[8231]` |  |
| `[8232]` | knock_probe_ramp_gate |
| `[8240]` | cnt_5BE2_set |
| `[8242]` |  |
| `[8244]` |  |
| `[8246]` |  |
| `[8249]` | cnt_798C_pos |
| `[8258]` | kc_adv_max_blended_8258 |
| `[825C]` |  |
| `[8260]` |  |
| `[8268]` |  |
| `[826C]` | kc_gain_0AE664 |
| `[8276]` |  |
| `[828C]` |  |
| `[8290]` | flkc_last_step |
| `[8296]` |  |
| `[8299]` |  |
| `[8584]` |  |
| `[895C]` | idle_speed_target_final |
