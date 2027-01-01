#!/usr/bin/env python3
"""How long the ECU needs for one log row, for a few request sizes (item 610).  Model bus of item 387, real ROM code; the logger's own delay is not in it."""
import os, sys
from concurrent.futures import ProcessPoolExecutor
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_scan_tool_message_layer import ask, summary


def ms(n):
    return n, round(summary(ask(n))['last'] - .3, 1)


if __name__ == '__main__':
    with ProcessPoolExecutor(4) as p:
        for n, t in p.map(ms, [int(x) for x in sys.argv[1:]] or [46, 64, 69, 73, 84]):
            print(f'{n} bytes: {t} ms of the 40 ms between two rows')
