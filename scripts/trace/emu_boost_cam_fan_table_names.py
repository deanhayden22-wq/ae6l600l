#!/usr/bin/env python3
"""Item 878 (plan row 678): the lookup tables of boost, cams, fans and pumps.  The checks are those of emu_fuel_table_names.py, for another area of the code."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_fuel_table_names as N

if __name__ == '__main__': sys.exit(not N.main('boost-cams-fans'))
