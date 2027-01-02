#!/usr/bin/env python3
"""Run several check scripts, two at a time, and say which pass.  Plan row 1211, item 1211.

    python3 scripts/trace/run_checks.py                     the scripts of items 995 to 1235 and the scripts for the car (about 13 minutes)
    python3 scripts/trace/run_checks.py knock_flag.py ...   only these, from scripts/trace/ or scripts/
"""
import os, re, subprocess, sys, time
from multiprocessing.pool import ThreadPool
H = os.path.dirname(os.path.abspath(__file__)); ALL = ['emu_baseline_in_a_cut.py', 'press_knock.py', 'put_back_19g.py', 'heat_or_tune.py', 'plate_and_air.py', 'knock_flag.py', 'lines_agree.py', 'december_timing_and_presses.py', 'knock_by_day.py', 'blind_time_after_press.py', 'where_no_knock_answer.py', 'what_gets_into_flkc.py', 'pages_found.py', 'year_in_the_logs.py', 'steps_after_press.py', 'equal_seconds.py', 'cost_of_press_steps.py', 'emu_stop_press_flags.py', 'emu_score_log.py', 'presses_that_knock.py', 'emu_count_and_step.py', 'logcfg_types.py', 'before_a_highway_step.py', 'first_drive_page.py', 'rising_load_everywhere.py', 'mixture_where_it_knocks.py', 'late_fuel_or_walls.py', 'lean_rise_by_temperature.py', 'emu_more_load_rise_fuel.py', 'emu_window_b.py', 'points_a_log_answers.py', 'window_b_in_logs.py', 'shift_knock_no_rise.py', 'knock_by_rpm_and_cost.py', 'knock_by_place.py', 'old_points_rest.py', 'lean_rise_by_tune.py', 'starts_throttle_closed.py', 'emu_cold_only_rise_fuel.py', 'lean_control_by_log.py', 'emu_last_eight_cells.py', 'emu_cold_start_f_g.py', 'ac_from_old_logs.py', 'emu_warm_pedal_up.py', 'knock_with_ac.py', 'names_that_clash.py', 'idle_with_ac.py', 'trim_with_ac.py', 'clutch_slip.py', 'spool_by_tune.py', 'warm_up.py', 'alarms_check.py', 'idle_trim_why.py', 'fans_and_trim.py', 'idle_reading_19g.py', 'after_a_drive_check.py', 'emu_car_log_list.py', 'lean_while_rising.py', 'emu_rising_load_terms.py', 'knock_forecast_19g.py', 'emu_margin_in_a_rise.py', 'old_open_points.py', 'rev_cut_old_logs.py', 'results_page_2.py', 'knock_or_noise.py --test', 'loud_cylinder.py --test', 'check_19g.py --test', 'check_car.py --test']

SAYS = re.compile(r'(?m)^\s*(?:\S+ ){0,2}FAIL(?:ED)?\b')


def one(c):
    n, *a = c.split(); f = next((p for p in (os.path.join(H, n), os.path.join(H, '..', n)) if os.path.exists(p)), None); t = time.time()
    if not f: return c, False, 0, 'no such script'
    try: r = subprocess.run([sys.executable, f, *a], capture_output=True, text=True, timeout=2400, cwd=os.path.join(H, '..', '..')); o = (r.stdout.strip().split('\n') or [''])[-1]; ok = r.returncode == 0 and not SAYS.search(r.stdout)   # about 70 older scripts print FAIL and still end with 0 (item 1776)
    except subprocess.TimeoutExpired: ok, o = False, 'over 40 minutes'
    print(f'{"PASS" if ok else "FAIL"}  {c}: {time.time() - t:.0f} s, {o[:80]}', flush=True); return c, ok, 0, o


if __name__ == '__main__':
    R = ThreadPool(2).map(one, sys.argv[1:] or ALL, 1); bad = [r[0] for r in R if not r[1]]; print(f'ALL PASS {len(R)}' if not bad else f'FAIL: {bad}'); sys.exit(bool(bad))
