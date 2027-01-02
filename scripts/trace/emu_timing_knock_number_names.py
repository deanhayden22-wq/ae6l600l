#!/usr/bin/env python3
"""Item 866: the single numbers of timing and knock.  The checks are those of emu_fuel_number_names.py, for another area of the code."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_fuel_number_names as N

if __name__ == '__main__':
    sys.exit(not N.main('timing-and-knock')[2])
