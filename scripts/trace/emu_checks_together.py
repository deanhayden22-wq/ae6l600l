#!/usr/bin/env python3
"""Item 895 (plan row 695): do the checks of items 800 on still pass together, on the labels and pages as they are now?
   C1 every item 800 to 894 and 896 that names a check script has the script; C2 each script runs and passes (scripts/trace/run_item_checks.py)"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H)
import run_item_checks as K

if __name__ == '__main__':
    s = K.scripts(800, 899, ('emu_checks_together.py',)); no = [n for n, a in s.items() if not os.path.exists(os.path.join(H, a[0]))]
    print('FAIL ' if no or len(s) < 90 else 'PASS ', f'C1  {len(s)} items with a check script, {len(no)} scripts missing', no)
    r = K.run(800, 899, 5, ('emu_checks_together.py',)); bad = [n for n, ok, _ in r if not ok]
    print('FAIL ' if bad else 'PASS ', f'C2  {len(r)} scripts, {sum(k for *_, k in r)} checks passed, {len(bad)} scripts failed', bad)
    ok = not (no or bad) and len(s) >= 90; print(f'\n{len(r)} scripts.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
