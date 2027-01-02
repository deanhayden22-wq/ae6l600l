#!/usr/bin/env python3
"""Item 877 (plan row 677): the lookup tables of idle speed and idle air.  The checks are those of emu_fuel_table_names.py, for another area of the code."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_fuel_table_names as N

if __name__ == '__main__': sys.exit(not N.main('idle'))
