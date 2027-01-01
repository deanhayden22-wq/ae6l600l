#!/usr/bin/env python3
"""The whole program (fast_emu.py) with a simple car around it: sensors as converter counts, a throttle plate that follows its motor, tumble valves
that work.  Used by the checks of plan rows 282 and later.
    c = Car('20.19e', 'full pedal'); c.drive(8000); c.counts({0x4042: 0}); c.drive(200, each=lambda c, t: ...); c.f(0x5C98)
Engine speed, road speed and gear are given (c.state(...)); pressure, airflow, pedal and temperatures are sensor volts and go through the program.
Not fed: cams, network, heaters, fuel level.  The ECU's checks of its own chips are left out (emu_sensor_failures.OWN)."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import fast_emu as Q, log_replay as P, emu_editor_limits as M
from emu_sensor_failures import OWN, STATE, HEALTHY, V, Valves
MAP, MAF, IAT, ECT, BATT, PLATE1, PLATE2, PEDAL1, PEDAL2, KNOCK = 0x4040, 0x4042, 0x4060, 0x405E, 0x402C, 0x4024, 0x4028, 0x4036, 0x4038, 0x4062


class Car:
    """Coolant at start [6354] stays 0 unless given: no after-start extras, as on a car running for more than a minute.  force={0x6354: 90.} is a warm start (item 476)."""
    def __init__(s, name='20.19e', state='cruise', rom=None, force=None, fine=True, gear=4, raw=None):
        s.rom = rom or M.ROMS[name]; g = lambda a: struct.unpack('>f', s.rom[a:a + 4])[0]
        s.o, s.k = g(0xD8ADC), g(0xD8AD8); st = {k: float(v) for k, v in (STATE[state] if isinstance(state, str) else state).items()}      # floats: an int would be stored as raw bits
        s.good = {**HEALTHY, **s.inputs(st), **(raw or {})}; s.bad = {}; s.rpm = st['rpm']
        s.e = Q.Fast(s.rom, force={**P.NORMAL, **s.cells(st), 0x6810: gear, 0x5FC0: gear, 0x6898: 745., 0x689C: 745., 0x65A9: 1, 0x65A2: 0, **(force or {})},
                     raw=dict(s.good), codes=None, sensors=True, fine=fine)
        for a in OWN: s.e.c.stub[a >> 1] = 1
        s.e.free(0x7CF9, 0x7CFA, 0x7CFB, 0x7CFC, 0x7CFD)
        for a in (0x2570, 0x2564, 0x2566, 0x2568, 0x256A, 0x256E, 0x2540, 0x2E2A, 0x2E3E, 0x2EB0, 0x2F1C, 0x2F1E): s.e.put(a, 2, 0x00FF)
        s.e.call(0x20F32); s.valve = Valves(); s.plate = 20.; s.t = 0
        s.f, s.b, s.u16 = s.e.f, s.e.b, s.e.u16

    def pressure(s, mm): return max(0, min(65535, round((mm - s.o) / s.k / 5 * 65536)))
    def cells(s, st): return {0x6624: st['rpm'], 0x679C: st['rpm'], 0x65FC: st['speed'], 0x6600: st['speed']}
    def inputs(s, st): return {PEDAL1: V(st['pedal']), PEDAL2: V(st['pedal']), MAP: s.pressure(st['map']), MAF: V(st['maf'])}

    def state(s, st):
        """another driving state: a name of STATE or a dict with rpm, pedal (V), map (mmHg), maf (V), speed (km/h)"""
        st = {k: float(v) for k, v in (STATE[st] if isinstance(st, str) else st).items()}      # an int would be stored as raw bits
        s.rpm = st['rpm']; s.e.set(s.cells(st)); s.good.update(s.inputs(st))

    def counts(s, d): s.good.update(d)
    def fault(s, d): s.bad = dict(d)                                      # replaces a reading until fault({})

    def drive(s, ms, each=None):
        def step(e, _):
            goal = e.f(0x2150) if e.b(0x973A) else e.f(0x8CE0)
            s.plate += max(-2., min(2., (goal - s.plate) * .2))
            p = max(0, min(65535, round(s.plate / 125 * 65536)))
            s.good.update({PLATE1: p, PLATE2: max(0, min(65535, round((p / 65536 * 125 + 31.25) / 156.25 * 65536))), **s.valve.step(e)})
            e.count({**s.good, **s.bad}); s.t += 1
            if each: each(s, s.t)
        s.e.run(ms, each=step, rpm=lambda: s.rpm)
        return s

    def said(s, since=0): return [(t - since, c) for t, c in s.e.said if t >= since]
