#!/usr/bin/env python3
"""Item 867: the single numbers of open loop, idle fuel and the fuel cuts.  The checks are those of emu_fuel_number_names.py, for another area of the code."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_fuel_number_names as N

if __name__ == '__main__':
    sys.exit(not N.main('open-loop-and-cuts')[2])
