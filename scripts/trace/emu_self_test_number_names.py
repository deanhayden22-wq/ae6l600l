#!/usr/bin/env python3
"""Item 871: the single numbers of the self-tests, the drivers and the shared library.  The checks are those of emu_fuel_number_names.py, for another area of the code."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_fuel_number_names as N

if __name__ == '__main__':
    sys.exit(not N.main('self-tests', [N.AREAS['self-tests'], *N.MORE])[2])
