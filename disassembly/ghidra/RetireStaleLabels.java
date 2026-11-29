// Removes the label names retired on 2026-08-19 by corrections items 91, 92 and 93,
// and on 2026-10-11 by items 96 and 97.
//
// WHY THIS EXISTS
// ImportAE5L600L.java labels with createLabel(addr, name, true), which ADDS a
// label and makes it primary. It never removes one, and Ghidra allows several
// labels per address. So deleting a labelComment call from the import script
// stops it being re-added but does NOT remove it from a program it was already
// applied to -- the stale name stays as a secondary symbol, still searchable and
// still shown in the Symbol Tree.
//
// The first 129 names below were retired because the evidence contradicts them:
//   * 105 asserted an ISR dispatch table at 0x00E5EC-0x00E6C0 that does not
//     exist -- item 84 proved it is the literal pool of the 0x00E4xx task stubs,
//     and none of the 51 addresses it holds is in the 0x0-0x400 vector table.
//   *   5 put float/descriptor names on six-instruction byte flag readers.
//   *  the rest were duplicates or superseded identities.
//
// A further 21 names (19 on code, 2 on RAM) were retired by items 96 and 97: each
// described a larger or different body than the code at the labelled address.
//
// Safe to run more than once: a name that is already gone just reports 0.
// It removes ONLY these exact (address, name) pairs -- your own labels, and the
// current correct ones, are untouched.
//
//@author  AE5L600L disassembly project
//@category Data

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Symbol;

public class RetireStaleLabels extends GhidraScript {

    private int drop(long addr, String name) {
        try {
            Address a = toAddr(addr);
            for (Symbol s : getSymbols(name, null)) {
                if (s.getAddress().equals(a)) {
                    s.delete();
        // >>> BEGIN retired by sync_decoded_labels.py -- do not hand-edit >>>
        // Names removed from ImportAE5L600L.java because a decoded trace replaced
        // them (disassembly/maps/decoded_labels.json; corrections item 107 onward).
        n += drop(0x0000065CL, "rtos_startup");
        n += drop(0x00000C0CL, "Entry");
        n += drop(0x00000C0CL, "rtos_reset_entry");
        n += drop(0x00000D78L, "isr_int_acknowledge");
        n += drop(0x00002B8CL, "ISR_CommonDispatcher");
        n += drop(0x0000317CL, "interrupt_priority_set");
        n += drop(0x0000317CL, "irq_level_set");
        n += drop(0x00003190L, "irq_level_restore");
        n += drop(0x000035FCL, "inj_channel_timer_setup");
        n += drop(0x00007034L, "task10_avcs_solenoid_output");
        n += drop(0x0000AE50L, "task10_init_irq_scratch");
        n += drop(0x0000DF14L, "rtos_task10_sensors");
        n += drop(0x0000E4BAL, "rtos_task6_fuel_subB");
        n += drop(0x0000E508L, "jmp_to_048732");
        n += drop(0x0000E6C4L, "sched_event_clear");
        n += drop(0x0000E6E4L, "sched_event_post");
        n += drop(0x0000E774L, "sched_isr_common_entry");
        n += drop(0x0000E794L, "sched_timer_dispatch");
        n += drop(0x0000FBA4L, "watchdog_fault_reset");
        n += drop(0x0000FE22L, "charge_table_advance");
        n += drop(0x00010124L, "stubpool_target_25");
        n += drop(0x0001076AL, "charge_workspace_init");
        n += drop(0x00011880L, "io_F738_toggle_bit15");
        n += drop(0x00022CF4L, "check_engine_running");
        n += drop(0x00022F92L, "check_cl_active");
        n += drop(0x000278D2L, "check_maf_valid");
        n += drop(0x0002E7D8L, "check_fuel_7234");
        n += drop(0x0002E7E2L, "check_fuel_7235");
        n += drop(0x0002EFD2L, "fn_2EFD2_coolant_decay_bank");
        n += drop(0x0002FB1CL, "float_getter");
        n += drop(0x000301E4L, "fuel_pulse_width_calc");
        n += drop(0x00030430L, "status_byte_copy");
        n += drop(0x00030744L, "sensor_prep");
        n += drop(0x00031C9CL, "fuel_percyl_array_init");
        n += drop(0x00031DB4L, "avcs_control");
        n += drop(0x00032892L, "per_element_correction_calc");
        n += drop(0x00032958L, "correction_filter_reset_to_1");
        n += drop(0x00032AA8L, "fuel_correction_array");
        n += drop(0x00033460L, "fuel_aggregator_tail");
        n += drop(0x000340A0L, "afc_pi_output");
        n += drop(0x000343CEL, "pedal_hysteresis_flag_343CE");
        n += drop(0x00034488L, "afl_sub_dispatcher");
        n += drop(0x000344BAL, "afl_range_loop");
        n += drop(0x0003452AL, "afl_core_entry");
        n += drop(0x0003452AL, "afl_learning_core");
        n += drop(0x000345A4L, "afl_cl_active_check");
        n += drop(0x000345A4L, "cl_active_check");
        n += drop(0x00034778L, "afl_range_selection");
        n += drop(0x00034884L, "afl_learning_entry");
        n += drop(0x00034884L, "afl_value_update");
        n += drop(0x00034B1CL, "afl_value_store");
        n += drop(0x00034C54L, "afl_clol_gate");
        n += drop(0x00034C54L, "afl_clol_mode_check");
        n += drop(0x00034D52L, "afl_airflow_range_determination");
        n += drop(0x00034EC8L, "afl_airflow_processor");
        n += drop(0x00034EF4L, "afl_airflow_update");
        n += drop(0x0003580CL, "clol_transition_core");
        n += drop(0x00036008L, "clol_delay_manager_A");
        n += drop(0x0003606CL, "ol_enrichment_dispatch");
        n += drop(0x0003643AL, "ol_condition_checker");
        n += drop(0x00038158L, "main_ipw_calculator");
        n += drop(0x00038E30L, "ltft_learning_algorithm");
        n += drop(0x0003AB20L, "check_engine_status");
        n += drop(0x0003AE6CL, "overrun_fuelcut_classifier");
        n += drop(0x0003F00CL, "task49_base_advance");
        n += drop(0x0003FA8CL, "warmup_state_init");
        n += drop(0x0003FACEL, "warmup_mode_transition");
        n += drop(0x0003FCA2L, "task30_base_timing");
        n += drop(0x00040516L, "task34_timing_throttle");
        n += drop(0x00040520L, "task34_throttle_calc_sub");
        n += drop(0x000415B8L, "task36_timing_percond");
        n += drop(0x000419BAL, "task37_timing_multiaxis");
        n += drop(0x00041A02L, "task37_stage1");
        n += drop(0x00041A48L, "task37_stage2");
        n += drop(0x00041A7EL, "task37_stage3");
        n += drop(0x00041BE4L, "timing_oneshot_retard");
        n += drop(0x0004438CL, "task11_knock_flag_read");
        n += drop(0x000448F4L, "task10_knock_config");
        n += drop(0x00044DB0L, "load_lag_filter_and_delta");
        n += drop(0x00045970L, "task01_knock_timing_fb");
        n += drop(0x00047C40L, "task10_clol_gate_update");
        n += drop(0x00048732L, "isr22_injection_pw_apply");
        n += drop(0x00048732L, "isr_rcan1");
        n += drop(0x00048732L, "ol_fuel_correction_calc");
        n += drop(0x00050A5AL, "etb_safety_interlock");
        n += drop(0x00050DE2L, "etb_target_compute_main");
        n += drop(0x000517A0L, "sensor_composite_calc");
        n += drop(0x000582ACL, "check_diag_state");
        n += drop(0x0005CC9AL, "sensor_diag_helper");
        n += drop(0x0005D1CAL, "diag_monitor_status_read_B");
        n += drop(0x0005D1D0L, "diag_monitor_status_read");
        n += drop(0x0005D37EL, "float_to_u8_scaled_5D37E");
        n += drop(0x0005E76AL, "diag_monitor_noop");
        n += drop(0x0005E788L, "diag_monitor_pack_write_36BA");
        n += drop(0x0005E798L, "diag_monitor_pack_write_36BC");
        n += drop(0x00066626L, "evap_ect_threshold_lookup");
        n += drop(0x00071AFAL, "sensor_conditional_calc");
        n += drop(0x00098686L, "dtc_status_check");
        n += drop(0x0009CFEEL, "dtc_scan_loop");
        n += drop(0x0009D052L, "dtc_counter_update");
        n += drop(0x000BDB92L, "peripheral_io_init");
        n += drop(0x000BDBCCL, "desc_read_float_safe");
        n += drop(0x000BDC6AL, "peripheral_io_config");
        n += drop(0x000BDCB6L, "desc_read_int_safe");
        n += drop(0x000BDD5AL, "peripheral_io_read");
        n += drop(0x000BDD88L, "peripheral_io_write");
        n += drop(0x000BE588L, "fmac_interp_uint8");
        n += drop(0x000BE598L, "fmac_interp_uint16");
        n += drop(0x000BE5A8L, "axis_frac_to_uint8");
        n += drop(0x000BE5D8L, "axis_frac_to_uint16");
        n += drop(0x000BE608L, "float_deadband_check");
        n += drop(0x000BE654L, "int32_div_sat");
        n += drop(0x000BE800L, "float_clamp_with_step");
        n += drop(0x000BE830L, "table_desc_1d_float");
        n += drop(0x000BE874L, "LowPW_TableProcessor");
        n += drop(0x000BE88CL, "table_desc_2d_uint8");
        n += drop(0x000BE8C4L, "table_desc_2d_uint16");
        n += drop(0x000BE8E4L, "table_desc_2d_typed");
        n += drop(0x000BE944L, "table_desc_2d_uint16_int");
        n += drop(0x000BE980L, "uint8_unpack");
        n += drop(0x000BE990L, "uint16_unpack");
        n += drop(0x000BEA6CL, "int_fixpoint_lerp");
        n += drop(0x000BEAB8L, "int_count_shifts");
        n += drop(0x000BECA8L, "LowPW_AxisLookup");
        n += drop(0x000BECDCL, "axis_lookup_2d");
        n += drop(0x000BED98L, "axis_lookup_2d_typed");
        n += drop(0xFFFF0000L, "SH7058_STBCR");
        n += drop(0xFFFF0004L, "SH7058_STBCR2");
        n += drop(0xFFFF0008L, "SH7058_STBCR3");
        n += drop(0xFFFF1230L, "SH7058_TIER_MTU0");
        n += drop(0xFFFF12B8L, "SH7058_SCI_TDR");
        n += drop(0xFFFF2060L, "sched_event_count");
        n += drop(0xFFFF318CL, "evap_pressure_baseline");
        n += drop(0xFFFF36BEL, "inj_ign_port_status");
        n += drop(0xFFFF3836L, "dtc_monitor_state");
        n += drop(0xFFFF3836L, "io_ign_driver_ctrl");
        n += drop(0xFFFF62E4L, "throttle_angle_change");
        n += drop(0xFFFF63B0L, "adc_processed_temperature_B");
        n += drop(0xFFFF63B8L, "maf_sample_prev");
        n += drop(0xFFFF63BCL, "maf_sample_curr");
        n += drop(0xFFFF63C0L, "maf_uncompensated_gps");
        n += drop(0xFFFF63FCL, "barometric_pressure");
        n += drop(0xFFFF641CL, "ffb_641C_latch");
        n += drop(0xFFFF6430L, "adc_processed_secondary");
        n += drop(0xFFFF6458L, "gbr_adc_6458");
        n += drop(0xFFFF653CL, "o2_sensor_voltage");
        n += drop(0xFFFF653CL, "ram_sensor_val");
        n += drop(0xFFFF6540L, "o2_sensor_conditioned");
        n += drop(0xFFFF65C5L, "engine_running_flag");
        n += drop(0xFFFF65F6L, "byte_65F6_copy_of_415C");
        n += drop(0xFFFF65F6L, "cl_active_flag");
        n += drop(0xFFFF6790L, "knock_active_flag");
        n += drop(0xFFFF67ECL, "dtc_maturation_counter_67EC");
        n += drop(0xFFFF6810L, "ol_condition_selector");
        n += drop(0xFFFF6A29L, "flags_6A29_bit5_cleared_by_revlim");
        n += drop(0xFFFF6A29L, "gbr_adc_6A29");
        n += drop(0xFFFF6A84L, "gbr_adc_6A84");
        n += drop(0xFFFF6C48L, "diag_status_code_6C48");
        n += drop(0xFFFF726CL, "transient_state_flag");
        n += drop(0xFFFF72DCL, "coolant_decay_charge_value");
        n += drop(0xFFFF7348L, "fuel_base_factor");
        n += drop(0xFFFF7354L, "gbr_fuel_7354");
        n += drop(0xFFFF7374L, "gbr_fuel_7374");
        n += drop(0xFFFF7474L, "intake_previous_output");
        n += drop(0xFFFF7478L, "intake_duty_correction");
        n += drop(0xFFFF7480L, "intake_avcs_workspace");
        n += drop(0xFFFF76D4L, "fuel_enrichment_A");
        n += drop(0xFFFF770CL, "correction_filter_base");
        n += drop(0xFFFF7710L, "gbr_fuel_7710");
        n += drop(0xFFFF7730L, "fuel_correction_array_base");
        n += drop(0xFFFF77BCL, "fuel_pipeline_base");
        n += drop(0xFFFF77C8L, "afc_output");
        n += drop(0xFFFF7804L, "afc_p_total");
        n += drop(0xFFFF7808L, "afc_i_total");
        n += drop(0xFFFF7810L, "afc_pi_blend_out");
        n += drop(0xFFFF7820L, "afc_clamped_output");
        n += drop(0xFFFF7874L, "gbr_afc_7874");
        n += drop(0xFFFF787EL, "gbr_afc_787E");
        n += drop(0xFFFF787FL, "afl_airflow_range_idx");
        n += drop(0xFFFF7904L, "afc_aggregator_output");
        n += drop(0xFFFF7904L, "aggregator_fuel_output");
        n += drop(0xFFFF7904L, "ctl7904_out");
        n += drop(0xFFFF7904L, "fuel_corr_param_A");
        n += drop(0xFFFF798CL, "ol_enrichment_accum");
        n += drop(0xFFFF798CL, "timing_state_var");
        n += drop(0xFFFF79A0L, "ol_blend_coeff");
        n += drop(0xFFFF79C0L, "gbr_afc_79C0");
        n += drop(0xFFFF79C4L, "ol_delay_counter_B");
        n += drop(0xFFFF79C6L, "ol_mode_state");
        n += drop(0xFFFF7A78L, "gbr_afl_7A78");
        n += drop(0xFFFF7AA0L, "gbr_afl_7AA0");
        n += drop(0xFFFF7AB0L, "injector_trim_workspace");
        n += drop(0xFFFF7AF4L, "fuel_ipw_state_B");
        n += drop(0xFFFF7AF8L, "gbr_afl_7AF8");
        n += drop(0xFFFF7B38L, "wot_active_flag");
        n += drop(0xFFFF7B7CL, "gbr_afl_7B7C");
        n += drop(0xFFFF7B8CL, "gbr_afl_7B8C");
        n += drop(0xFFFF7C68L, "engine_status_flag");
        n += drop(0xFFFF7C6CL, "gbr_tim_7C6C");
        n += drop(0xFFFF7C78L, "task37_rpm_threshold");
        n += drop(0xFFFF7C80L, "gbr_tim_7C80");
        n += drop(0xFFFF7C82L, "gbr_tim_7C82");
        n += drop(0xFFFF7C92L, "gbr_tim_7C92");
        n += drop(0xFFFF7C9AL, "tier_state_7C9A");
        n += drop(0xFFFF7CAAL, "overrun_dwell_counter");
        n += drop(0xFFFF7D68L, "throttle_delta_pos");
        n += drop(0xFFFF7E4CL, "transient_accum_ptr");
        n += drop(0xFFFF7E90L, "fn_3684A_term_7E90");
        n += drop(0xFFFF7E90L, "timing_output_A");
        n += drop(0xFFFF7E90L, "warmup_corr_cyl0");
        n += drop(0xFFFF7EC0L, "base_advance_state");
        n += drop(0xFFFF7F0CL, "timing_blend_app");
        n += drop(0xFFFF7F10L, "gbr_base_timing_ws");
        n += drop(0xFFFF7F74L, "gbr_tim_7F74");
        n += drop(0xFFFF7F8CL, "gbr_tim_7F8C");
        n += drop(0xFFFF7FB0L, "gbr_tim_7FB0");
        n += drop(0xFFFF7FBCL, "timing_final_advance");
        n += drop(0xFFFF7FD4L, "gbr_base_corr_init_ws");
        n += drop(0xFFFF8000L, "gbr_base_percond_ws");
        n += drop(0xFFFF8020L, "gbr_kflk_8020");
        n += drop(0xFFFF8028L, "kflk_retard_arbitrated");
        n += drop(0xFFFF8034L, "task37_prev_tier_latch");
        n += drop(0xFFFF805CL, "gbr_kflk_805C");
        n += drop(0xFFFF8080L, "knock_flkc_workspace");
        n += drop(0xFFFF81F8L, "knock_thresh_config");
        n += drop(0xFFFF8258L, "flkc_fg_limit_FR15");
        n += drop(0xFFFF8258L, "flkc_retard");
        n += drop(0xFFFF8258L, "knock_metric_accum");
        n += drop(0xFFFF826CL, "knock_metric_gain");
        n += drop(0xFFFF8277L, "roughness_detection");
        n += drop(0xFFFF829EL, "flkc_fg_enable");
        n += drop(0xFFFF85D4L, "gbr_eng_85D4");
        n += drop(0xFFFF85D7L, "fuel_system_state");
        n += drop(0xFFFF85DCL, "knock_fuel_interlock");
        n += drop(0xFFFF8910L, "ignition_system_state");
        n += drop(0xFFFF895CL, "clamped_diff_895C");
        n += drop(0xFFFF895CL, "injector_data");
        n += drop(0xFFFF897EL, "gbr_sens_897E");
        n += drop(0xFFFF8E65L, "gbr_sched_8E65");
        n += drop(0xFFFF8ECCL, "gbr_sched_8ECC");
        n += drop(0xFFFF8EDCL, "ol_dispatch_gate");
        n += drop(0xFFFF8EDCL, "sched_disable_flag");
        n += drop(0xFFFF972CL, "gbr_learn_972C");
        // <<< END retired by sync_decoded_labels.py <<<
                    println("  removed " + name + " at " + a);
                    return 1;
                }
            }
        } catch (Exception e) {
            println("  WARN " + name + ": " + e.getMessage());
        }
        return 0;
    }

    @Override
    public void run() throws Exception {
        int n = 0;
        n += drop(0x000035A4L, "isr_handler_9");
        n += drop(0x00004BCAL, "isr_handler_24");
        n += drop(0x00005798L, "isr_handler_32");
        n += drop(0x00005840L, "isr_handler_2");
        n += drop(0x00005980L, "isr_handler_39");
        n += drop(0x0000658CL, "isr_handler_38");
        n += drop(0x00007D12L, "isr_handler_52");
        n += drop(0x0000812CL, "isr_handler_35");
        n += drop(0x000081C8L, "isr_handler_40");
        n += drop(0x000084D8L, "isr_handler_49");
        n += drop(0x00008528L, "isr_handler_14");
        n += drop(0x000085ACL, "isr_handler_18");
        n += drop(0x000099E4L, "isr_handler_47");
        n += drop(0x00009A14L, "isr_handler_13");
        n += drop(0x00009A34L, "isr_handler_17");
        n += drop(0x00009A58L, "isr_handler_6");
        n += drop(0x0000A694L, "isr_handler_50");
        n += drop(0x0000A844L, "isr_handler_29");
        n += drop(0x0000A878L, "isr_handler_11");
        n += drop(0x0000ACFCL, "isr_handler_36");
        n += drop(0x0000BB32L, "isr_handler_51");
        n += drop(0x0000C36CL, "isr_handler_28");
        n += drop(0x0000C370L, "isr_handler_31");
        n += drop(0x0000CBACL, "isr_handler_4");
        n += drop(0x0000CBEEL, "isr_handler_8");
        n += drop(0x0000D1F4L, "isr_handler_48");
        n += drop(0x0000D268L, "isr_handler_7");
        n += drop(0x0000D3DCL, "isr_handler_19");
        n += drop(0x0000D4FCL, "isr_handler_34");
        n += drop(0x0000D658L, "isr_handler_3");
        n += drop(0x0000D8D0L, "isr_handler_45");
        n += drop(0x0000D940L, "isr_handler_12");
        n += drop(0x0000E5ECL, "dtbl_isr_handler_0");
        n += drop(0x0000E5ECL, "isr_dispatch_table");
        n += drop(0x0000E5F0L, "dtbl_isr_handler_1");
        n += drop(0x0000E5F4L, "dtbl_isr_handler_2");
        n += drop(0x0000E5F8L, "dtbl_isr_handler_3");
        n += drop(0x0000E5FCL, "dtbl_isr_handler_4");
        n += drop(0x0000E600L, "dtbl_isr_handler_5");
        n += drop(0x0000E604L, "dtbl_isr_handler_6");
        n += drop(0x0000E608L, "dtbl_isr_handler_7");
        n += drop(0x0000E60CL, "dtbl_isr_handler_8");
        n += drop(0x0000E610L, "dtbl_isr_handler_9");
        n += drop(0x0000E614L, "dtbl_isr_handler_10");
        n += drop(0x0000E618L, "dtbl_isr_handler_11");
        n += drop(0x0000E61CL, "dtbl_isr_handler_12");
        n += drop(0x0000E620L, "dtbl_isr_handler_13");
        n += drop(0x0000E624L, "dtbl_isr_handler_14");
        n += drop(0x0000E628L, "dtbl_isr_task_scheduler");
        n += drop(0x0000E628L, "sched_table_main");
        n += drop(0x0000E62CL, "dtbl_isr_handler_16");
        n += drop(0x0000E630L, "dtbl_isr_handler_17");
        n += drop(0x0000E634L, "dtbl_isr_handler_18");
        n += drop(0x0000E638L, "dtbl_isr_handler_19");
        n += drop(0x0000E63CL, "dtbl_isr_handler_20");
        n += drop(0x0000E640L, "dtbl_isr_rcan0");
        n += drop(0x0000E644L, "dtbl_isr_rcan1");
        n += drop(0x0000E648L, "dtbl_isr_handler_23");
        n += drop(0x0000E64CL, "dtbl_isr_handler_24");
        n += drop(0x0000E650L, "dtbl_isr_handler_25");
        n += drop(0x0000E654L, "dtbl_isr_handler_26");
        n += drop(0x0000E658L, "dtbl_isr_handler_27");
        n += drop(0x0000E65CL, "dtbl_isr_handler_28");
        n += drop(0x0000E660L, "dtbl_isr_handler_29");
        n += drop(0x0000E664L, "dtbl_isr_handler_30");
        n += drop(0x0000E668L, "dtbl_isr_handler_31");
        n += drop(0x0000E66CL, "dtbl_isr_handler_32");
        n += drop(0x0000E670L, "dtbl_isr_handler_33");
        n += drop(0x0000E674L, "dtbl_isr_handler_34");
        n += drop(0x0000E678L, "dtbl_isr_handler_35");
        n += drop(0x0000E67CL, "dtbl_isr_handler_36");
        n += drop(0x0000E680L, "dtbl_isr_handler_37");
        n += drop(0x0000E684L, "dtbl_isr_handler_38");
        n += drop(0x0000E688L, "dtbl_isr_handler_39");
        n += drop(0x0000E68CL, "dtbl_isr_handler_40");
        n += drop(0x0000E690L, "dtbl_isr_handler_41");
        n += drop(0x0000E694L, "dtbl_isr_handler_42");
        n += drop(0x0000E698L, "dtbl_isr_handler_43");
        n += drop(0x0000E69CL, "dtbl_isr_handler_44");
        n += drop(0x0000E6A0L, "dtbl_isr_handler_45");
        n += drop(0x0000E6A4L, "dtbl_isr_handler_46");
        n += drop(0x0000E6A8L, "dtbl_isr_handler_47");
        n += drop(0x0000E6ACL, "dtbl_isr_handler_48");
        n += drop(0x0000E6B0L, "dtbl_isr_handler_49");
        n += drop(0x0000E6B4L, "dtbl_isr_handler_50");
        n += drop(0x0000E6B8L, "dtbl_isr_handler_51");
        n += drop(0x0000E6BCL, "dtbl_isr_handler_52");
        n += drop(0x0000E6C0L, "dtbl_isr_handler_53");
        n += drop(0x0000E774L, "ADC_StateMachine");
        n += drop(0x0000FC04L, "isr_handler_1");
        n += drop(0x0000FE22L, "isr_handler_10");
        n += drop(0x00010124L, "isr_handler_25");
        n += drop(0x0001076AL, "isr_handler_23");
        n += drop(0x00010800L, "event_notify");
        n += drop(0x00010A46L, "isr_handler_0");
        n += drop(0x00010D58L, "isr_handler_20");
        n += drop(0x00023E48L, "fuel_desc_reader");
        n += drop(0x000278D2L, "dwell_calculator");
        n += drop(0x000281DCL, "sensor_scale_helper");
        n += drop(0x000297A0L, "float_load_from_desc");
        n += drop(0x0002999CL, "flkc_flag_slot15");
        n += drop(0x000299BCL, "float_store_to_ram");
        n += drop(0x00047B66L, "isr_handler_26");
        n += drop(0x0004907CL, "isr_handler_5");
        n += drop(0x00049A7AL, "isr_handler_27");
        n += drop(0x00049BA4L, "isr_handler_30");
        n += drop(0x00049CF0L, "isr_handler_33");
        n += drop(0x0004A03EL, "isr_handler_37");
        n += drop(0x0004A420L, "isr_handler_41");
        n += drop(0x0004A674L, "isr_handler_42");
        n += drop(0x0004A6C6L, "isr_handler_43");
        n += drop(0x0004A6FAL, "isr_handler_44");
        n += drop(0x0004A94CL, "isr_task_scheduler");
        n += drop(0x0004AA58L, "isr_handler_16");
        n += drop(0x0004AE7CL, "isr_handler_46");
        n += drop(0x0004AE82L, "isr_handler_53");
        n += drop(0x000AD090L, "OL_Enrich_RampRate_Desc");
        n += drop(0x000AD090L, "desc_1D_RPM_wide_u16_9");
        n += drop(0x000AD620L, "desc_2D_ThrottlexRPM_u8_10x9");
        n += drop(0x000AD848L, "desc_2D_ThrottlexRPM_u16_10x9");
        n += drop(0x000AD928L, "desc_afc_pi_blend_2D");
        n += drop(0x000BEA40L, "float_lerp");
        n += drop(0x000BEAB0L, "table_lookup_err_scale");
        n += drop(0xFFFF1288L, "ISR_NestingContext");
        n += drop(0xFFFF20A0L, "system_state_cluster_base");
        n += drop(0xFFFF3234L, "flkc_fg_ref_FR14");
        n += drop(0xFFFF3248L, "flkc_fg_var_3248");
        n += drop(0xFFFF79A4L, "ol_condition_checker_GBR");
        n += drop(0xFFFF81ACL, "gbr_knock_81AC");
        // Retired 2026-10-11 by corrections items 96 and 97 (blind audit of
        // function labels): the description did not match the code at the address.
        n += drop(0x00000F4CL, "isr_dispatch_manager");
        n += drop(0x0000300EL, "injector_ic_trigger");
        n += drop(0x00009B2CL, "dt_float_correction");
        n += drop(0x0000A660L, "task10_knock_signal_read");
        n += drop(0x0000D118L, "clamp_filter");
        n += drop(0x0000DD52L, "rtos_task1_fast_minimal");
        n += drop(0x0000DE92L, "rtos_task4_minimal");
        n += drop(0x00011848L, "descriptor_interpolation");
        n += drop(0x00011880L, "atu_timer_capture_read");
        n += drop(0x00032958L, "fuel_correction_filter_init");
        n += drop(0x000343CEL, "afc_output_clamp");
        n += drop(0x00037ABAL, "injector_trim_application");
        n += drop(0x00037F00L, "afl_multiplier_computation");
        n += drop(0x00044DB0L, "task09_knock_det");
        n += drop(0x00045098L, "task02_knock_window");
        n += drop(0x000627D8L, "vvt_error_feedback");
        n += drop(0x00066C40L, "evap_test_sequence");
        n += drop(0x00066C40L, "task56_evap_test_sequence");
        n += drop(0x00071D14L, "sensor_float_clamp_b");
        n += drop(0xFFFF31A4L, "afl_interp_secondary");
        n += drop(0xFFFF31ACL, "afl_interp_primary");
        println("RetireStaleLabels: removed " + n + " of 393 stale label(s).");
        println("Now re-run ImportAE5L600L to apply the current names.");
    }
}
