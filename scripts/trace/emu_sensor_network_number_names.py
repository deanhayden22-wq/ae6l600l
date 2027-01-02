#!/usr/bin/env python3
"""Item 870: the single numbers of sensors, air conditioning, cruise control and network.  The checks are those of emu_fuel_number_names.py, for another area of the code."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_fuel_number_names as N

if __name__ == '__main__':
    sys.exit(not N.main('sensors-and-network')[2])
