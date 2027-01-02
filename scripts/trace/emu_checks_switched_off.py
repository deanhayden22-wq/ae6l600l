#!/usr/bin/env python3
"""Item 888 (plan row 688): checks that are switched off by their number alone.  Running it tests each one and writes docs/checks-switched-off.md.
   N1 the comparison gives the same answer over the whole range the reading can have; N2 with the number moved to the middle of that range the answer
   changes, so the check itself works; N3 the number is the same in stock, 20.19c and 20.19e; N4 (bytes only) value outside the range."""
import json, os, random, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import table_probe as TP
import sh2e_emu as EM
ROWS = """
0CBDBC under 64D8 02F2D8 injection_angle_by_valves_pedal_limit_1
0CBDC0 under 64D8 02F2D8 injection_angle_by_valves_pedal_limit_2
0CBDC4 under 62F8 02F2D8 injection_angle_by_valves_throttle_limit_1
0CBDC8 under 62F8 02F2D8 injection_angle_by_valves_throttle_limit_2
0CBF14 under 6624 032D52 afc_g2_predicate_rpm_limit_1
0CBF18 under 6624 032D52 afc_g2_predicate_rpm_limit_2
0CBF1C under 6624 032D52 afc_g2_predicate_rpm_limit_3
0CBF20 under 6624 032D52 afc_g2_predicate_rpm_limit_4
0CBF70 under 6350 033658 cl_target_step_on_enable_coolant_limit
0CBFD0 under 6624 033DBE cl_target_part_zero_rpm_limit_1
0CBFD4 under 6624 033DBE cl_target_part_zero_rpm_limit_2
0CBFD8 under 6624 033DBE cl_target_part_zero_rpm_limit_3
0CBFDC under 6624 033DBE cl_target_part_zero_rpm_limit_4
0CBFE0 under 62F8 033DBE cl_target_part_zero_throttle_limit_1
0CBFE4 under 62F8 033DBE cl_target_part_zero_throttle_limit_2
0CBFE8 under 65FC 033DBE cl_target_part_zero_speed_limit
0CBFEC under 65FC 033F9E cl_target_test_part_speed_limit
0CC014 under 64D8 0343CE ol_delay_window_term_pedal_limit_high
0CC018 under 64D8 0343CE ol_delay_window_term_pedal_limit_low
0D2B4C under 65FC 0410D4 cold_start_retard_speed_limit_1
0D2BA8 under 65FC 0410D4 cold_start_retard_speed_limit_2
0D2BEC under 65FC 040AF6 timing_integrator_bound_factors_speed_limit
0D2C18 over 6350 041A02 overrun_term_gate_coolant_limit
0D2C1C under 63F8 041A02 overrun_term_gate_load_limit
0D2C20 under 6624 041A02 overrun_term_gate_rpm_limit
0D2D00 under 6350 0430DC timing_term_one_call_arm_coolant_limit
0D2D0C under 63F8 0430DC timing_term_one_call_arm_load_limit
0D2D24 under 65FC 04346E low_pulse_timing_count_speed_limit
0D2D54 under 6624 043B7C knock_gain_range_select_rpm_limit_1
0D2D58 under 6624 043B7C knock_gain_range_select_rpm_limit_2
0D2DEC under 6624 044834 knock_probe_window_count_rpm_limit_1
0D2DF0 under 6624 044834 knock_probe_window_count_rpm_limit_2
0D2DF4 under 63F8 044834 knock_probe_window_count_load_limit_1
0D2DF8 under 63F8 044834 knock_probe_window_count_load_limit_2
0D2E50 under 6624 0450AE knock_probe_weight_rpm_limit_high
0CC308 under 6364 037ABA iat_ect_soak_filter_start_intake_air_temp_limit
0CC30C under 6350 037ABA iat_ect_soak_filter_start_coolant_limit
0CC360 under 65FC 03817C idle_correction_permission_dead_speed_limit
0CC40C under 65FC 03988E post_cut_fuel_speed_limit
0CC42C under 6624 0399FE plate_window_by_air_rpm_limit_1
0CC484 under 63C4 039E6E cl_limit_flags_off_airflow_limit
0CC4D0 under 6624 03AB94 resume_rpm_threshold_with_adders_limit
0CC4F8 under 65FC 03AF88 rpm_banded_count_threshold_ladder_speed_limit
0CC530 under 6624 03BB6C speed_limit_rpm_limit
0CC614 under 63F8 03A4FE high_load_limit_low
0CC618 under 63F8 03A4FE high_load_limit_high
0CC61C under 65FC 03A4FE high_load_speed_limit_low
0CC620 under 65FC 03A4FE high_load_speed_limit_high
0D2A20 under 62F8 03F368 ignition_timing_sum_and_clamp_throttle_limit
0D2A24 under 65FC 03F368 ignition_timing_sum_and_clamp_speed_limit
0D2A28 under 6624 03F368 ignition_timing_sum_and_clamp_rpm_limit_1
0D2A2C under 6624 03F368 ignition_timing_sum_and_clamp_rpm_limit_2
0D2A4C under 6350 03EBD8 press_timing_cap_trigger_dead_coolant_limit
0D2AB8 under 6624 03EF58 clutch_lift_pull_trigger_rpm_limit
0D2ACC under 65FC 03FBBC closed_throttle_blend_weight_speed_limit_low
0D636C under 6624 0567F6 throttle_phase_wait_stop_rpm_limit_high
0D64D8 under 65FC 050E0C idle_target_state_table_floors_speed_limit_high
0D6588 under 65FC 052084 idle_feedback_term_limiter_speed_limit_1
0D6658 under 65FC 053248 steering_air_request_speed_limit_high
0D6660 under 6624 053248 steering_air_request_rpm_limit_4
0D6664 under 6624 053248 steering_air_request_rpm_limit_5
0D6670 under 6624 053248 steering_air_request_rpm_limit_6
0D66B0 under 65FC 0536BC idle_air_in_gear_at_speed_limit
0D645C under 6624 04FEF2 idle_air_sum_second_rpm_limit_low
0D6460 under 6624 04FEF2 idle_air_sum_second_rpm_limit_high
0D9E90 under 6624 0616F0 cam_enable_limits_rpm_limit_3
0D9E94 under 6624 0616F0 cam_enable_limits_rpm_limit_4
0D9EF8 under 6624 062C42 cam_target_from_maps_rpm_limit_high
0D9EFC under 65FC 062C42 cam_target_from_maps_speed_limit_high
0D9F0C under 65FC 06297E cam_target_speed_limit_1
0D9F10 under 65FC 06297E cam_target_speed_limit_2
0D9F18 under 6624 06297E cam_target_rpm_limit
0D9F1C over 65FC 062A46 cam_target_zero_standing_speed_limit
0C0264 under 65FC 0124F0 ac_brake_press_counts_speed_limit
0C0BB0 under 65FC 01383C wastegate_duty_runner_speed_limit
0C14EC under 64D8 015DB6 sidrive_reset_count_pedal_limit
0C30E8 over 6624 01CF80 manifold_pressure_average_rpm_limit_low
0C30EC over 6624 01CF80 manifold_pressure_average_rpm_limit_high
0C31BC over 6624 021FE0 air_pump_pressure_rise_rpm_limit_1
0C31C0 over 6624 021FE0 air_pump_pressure_rise_rpm_limit_2
0C327C under 6624 0252D4 sai_cut_recent_flag_rpm_limit_high
0C3280 under 6624 0252D4 sai_cut_recent_flag_rpm_limit_low
0C3288 under 63C4 0252D4 sai_cut_recent_flag_airflow_limit_low
0C33B0 under 6350 01D540 plate_heat_correction_coolant_limit
0C34D8 over 6350 0266E0 purge_warmup_latch_coolant_limit
0C3514 under 6350 026410 unused_block_conditions_coolant_limit_high
0C351C over 6350 026410 unused_block_conditions_coolant_limit_low
0C3524 under 63C4 026512 airflow_counter_unused_limit_1
0C3528 under 63C4 026512 airflow_counter_unused_limit_2
0C4210 under 6898 0268AE purge_permission_bit7_outside_pressure_limit
0C4220 under 6624 0268AE purge_permission_bit7_rpm_limit_2
0C4224 under 6624 0268AE purge_permission_bit7_rpm_limit_3
0C4228 under 6624 0268AE purge_permission_bit7_rpm_limit_4
0C422C under 6624 0268AE purge_permission_bit7_rpm_limit_5
0C4230 under 64D8 0268AE purge_permission_bit7_pedal_limit_low
0C4234 under 64D8 0268AE purge_permission_bit7_pedal_limit_high
0C4E70 under 6624 07132C p0461_rpm_limit_1
0C4E80 under 6624 07132C p0461_rpm_limit_2
0C50BC under 6350 0724C8 vapour_pause_on_trim_coolant_limit_high
0C50C0 under 6624 0724C8 vapour_pause_on_trim_rpm_limit
0C50C4 under 63F8 0724C8 vapour_pause_on_trim_load_limit
0C5148 under 65FC 067D18 front_o2_data_conditions_speed_limit
0C542C under 6350 08EDAA p0128_drive_counts_coolant_limit
0C55F4 over 6624 06D95C air_valve_test_allowed_rpm_limit_high
0C5684 under 6624 08578C p0441_active_allowed_rpm_limit_high
"""
# what a reading can be at all: cell -> (lowest, highest, words)
RANGE = {'6624': (0, 8000, 'engine speed, rpm'), '65FC': (0, 255, 'speed, km/h'), '6350': (-40, 140, 'coolant, C'), '6354': (-40, 140, 'coolant at start, C'), '6364': (-40, 120, 'intake air, C'),
         '63F8': (0, 4, 'load, g/rev'), '64D8': (0, 100, 'pedal, %'), '62F8': (0, 100, 'throttle opening, %'), '62DC': (0, 100, 'throttle plate, %'), '63C4': (0, 441, 'airflow, g/s'), '40C8': (0, 500, 'airflow, g/s'),
         '6898': (300, 900, 'outside pressure, mmHg'), '620C': (0, 2000, 'manifold pressure, mmHg'), '4130': (0, 20, 'battery, V')}
X = [x.split() for x in ROWS.strip().splitlines()]
val = lambda rom, a: struct.unpack('>f', rom[a:a + 4])[0]
bits = lambda v: struct.unpack('>I', struct.pack('>f', v))[0]


def answers(fn, cell, num, img, points, seeds=40):
    """{reading: answers of the comparison number against reading}"""
    out = {}
    for v in points:
        vb, got = bits(v), set()
        for seed in range(seeds):
            e = TP.P(img); e.init[:] = b'\x01' * len(e.init); e.out = {}; e.setup(seed, fn); e.force = {0xFFFF0000 | cell: vb}; r = random.Random(seed)
            for i in range(4): e.R[4 + i] = r.choice((0, 0, 1, 1, 2, 3)); e.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
            for i in range(8, 15): e.R[i] = 0
            e.R[15], e.pr, e.pc = EM.STACK_TOP, EM.RETURN_MAGIC, fn; n = 0
            try:
                while e.pc != EM.RETURN_MAGIC and n < 5000:
                    n += 1; pc = e.pc
                    if pc in TP.OKCHK or pc in TP.STUB0: e.R[0], e.pc = 0, e.pr; continue
                    w = img[pc] << 8 | img[pc + 1]
                    if w & 0xF00F == 0xF005:                                       # fcmp/gt FRm,FRn : is FRn > FRm
                        a, b = e.FR[w >> 8 & 15] & 0xFFFFFFFF, e.FR[w >> 4 & 15] & 0xFFFFFFFF
                        if {a, b} == {vb, num}: got.add((a == num, struct.unpack('>f', struct.pack('>I', a))[0] > struct.unpack('>f', struct.pack('>I', b))[0]))
                    e.step()
            except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
        out[v] = got
    return out


def job(x):
    a, way, cell, fn, name = x; a, c, f = int(a, 16), int(cell, 16), int(fn, 16); lo, hi, _ = RANGE[cell]; s = (hi - lo) / 1000
    pts = [lo + s * .13, lo + s * 250.3, lo + s * 700.7, hi - s * .17]; v = val(TP.C, a)
    got = answers(f, c, bits(v), TP.C, pts); one = set().union(*got.values())
    mid = lo + s * 500; img = bytearray(TP.C); img[a:a + 4] = struct.pack('>f', mid); g2 = answers(f, c, bits(mid), bytes(img), [pts[0], pts[-1]])
    return x[0], v, bool(one), len(one) == 1, bool(g2[pts[0]]) and bool(g2[pts[-1]]) and g2[pts[0]].isdisjoint(g2[pts[-1]]), bool(g2[pts[0]] & g2[pts[-1]])


if __name__ == '__main__':
    with Pool(5) as p: G = {r[0]: r[1:] for r in p.imap_unordered(job, X)}
    hit = [x for x in X if G[x[0]][1]]; bad = [x[0] for x in hit if not G[x[0]][2]]; seen = {x[0] for x in hit if G[x[0]][3]}; stuck = [x[0] for x in hit if G[x[0]][4]]
    print('FAIL ' if bad else 'PASS ', f'N1  {len(hit)} of {len(X)} comparisons reached; {len(bad)} change their answer inside the range', bad[:6])
    print('FAIL ' if stuck else 'PASS ', f'N2  {len(seen)} change their answer once the number sits mid-range, {len(stuck)} do not; {len(hit) - len(seen)} share their value with a twin and count as read from the bytes', stuck[:6])
    o3 = [open(os.path.join(R, 'rom', n), 'rb').read() for n in ('ae5l600l.bin', 'AE5L600L 20g rev 20.19c.bin', 'AE5L600L 20g rev 20.19e.bin')]
    b3 = [x[0] for x in X if len({r[int(x[0], 16):int(x[0], 16) + 4] for r in o3}) > 1]
    print('FAIL ' if b3 else 'PASS ', f'N3  {len(b3)} differ between the three files', b3)
    def fires(x):
        v, (lo, hi, _) = val(TP.C, int(x[0], 16)), RANGE[x[2]]
        return (None if lo < v < hi else 'never' if (v <= lo) == (x[1] == 'under') else 'always')
    b4 = [(x[0], val(TP.C, int(x[0], 16))) for x in X if not fires(x)]
    print('FAIL ' if b4 else 'PASS ', f'N4  {len(b4)} numbers lie inside the range', b4[:6])
    ok = not (bad or stuck or b3 or b4)
    if ok:
        o = ['# Checks that are switched off by their number', '', f'{len(X)} comparisons that can only ever have one answer, because the number lies outside what the reading can be (corrections item 888). Made by `scripts/trace/emu_checks_switched_off.py`.', '',
             'All of them are the same in the stock ROM: the car maker switched them off this way. None has a definition in ECUFlash. **Nothing here needs a change.** Use the page to rule a check out: a "never" here is not why something happened, and an "always" holds nothing back.', '',
             '"Seen" = the comparison ran in the emulator over the whole range and never changed its answer. "Bytes" = read from the code only.', '']
        for c in dict.fromkeys(x[2] for x in X):
            q = [x for x in X if x[2] == c]; o += [f'## {RANGE[c][2][0].upper() + RANGE[c][2][1:]} (`0xFFFF{c}`)', '', '| Number | Value | Check | Answer | Routine | How |', '|---|---|---|---|---|---|']
            o += [f'| `0x{x[0]}` | {G[x[0]][0]:g} | reading {"under" if x[1] == "under" else "over"} the number: `{x[4]}` | {fires(x)} | `0x{x[3]}` | {"seen" if x[0] in seen else "bytes"} |' for x in q] + ['']
        open(os.path.join(R, 'docs/checks-switched-off.md'), 'w').write('\n'.join(o))
    print(f'\n{len(X)} comparisons.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
