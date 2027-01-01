"""Compare the tables of the definition file with the code that reads them (corrections items 433-435).
For a table with a lookup record: same axes (address and size), same number shown as the code works out, and the RAM cell that arrives
at the lookup in the emulator (table_probe).  For a list of numbers: the RAM cell it is compared with (constant_uses).
rows(...) gives the lines of docs/definition-names-checked.md; check(...) tests them."""
import json, os, re, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
sys.path[:0] = [os.path.join(R, p) for p in ('scripts/trace', 'scripts', 'scripts/mapping')]
import table_probe as P, defs, desc_types as D, constant_uses as CU
C = P.C
L4 = lambda a: int.from_bytes(C[a:a + 4], 'big')
U2 = lambda a: int.from_bytes(C[a:a + 2], 'big')
flat = lambda v: [x for y in v for x in (flat(y) if isinstance(y, list) else [y])]
NAME = {'6350': 'coolant', '6354': 'coolant', '6364': 'intake air temp', '6624': 'engine speed', '679C': 'map engine speed', '7F4C': 'map engine speed', '63F8': 'load', '63C4': 'airflow', '620C': 'manifold pressure',
        '6210': 'manifold minus outside pressure', '6898': 'outside pressure', '62DC': 'throttle plate', '64D8': 'pedal', '4130': 'battery', '8558': 'requested torque', '5CA0': 'boost error', '6634': 'rpm change',
        '62E4': 'plate change', '7324': 'base pulse', '7348': 'base pulse', '7344': 'base pulse', '7F6C': 'intake air timing term', '40E0': 'front sensor current', '4000': 'MAF voltage', '4150': 'engine speed', '6420': 'airflow', '895C': 'idle target',
        '65FC': 'speed', '3234': 'IAM', '5CA4': 'target boost', '5CB0': 'integral', '5C98': 'wastegate duty', '8258': 'knock advance', '4300': 'MAP voltage'}
WANT = {'coolant': 'Coolant', 'intake air temp': 'Intake Temp', 'engine speed': 'Engine Speed', 'map engine speed': 'Engine Speed', 'load': 'Engine Load', 'airflow': 'Mass Airflow|MAF', 'manifold pressure': 'Manifold Pressure',
        'manifold minus outside pressure': 'Manifold Pressure', 'outside pressure': 'Atmospheric', 'throttle plate': 'Throttle', 'pedal': 'Accelerator|Requested', 'battery': 'Battery', 'requested torque': 'Requested Torque', 'boost error': 'Boost Error',
        'rpm change': 'Engine Speed Delta', 'plate change': 'Throttle Angle Change', 'base pulse': 'Pulse', 'intake air timing term': 'IAT', 'front sensor current': 'Front Oxygen', 'MAF voltage': 'MAF', 'idle target': 'Idle Speed Error'}


# Sections of docs/definition-names-checked.md, by ECUFlash folder (the folders of 2027-01-01).
FUEL, TIMING, OTHER = '^(06|07|08|09|10|11) ', '^(03|04|05) ', '^(01|02|12|13|14|15|16|99) '


def notes():
    """The hand-written remarks of the three scripts together: a table keeps its remark when it changes folder."""
    import emu_definition_fuel_tables as F, emu_definition_timing_tables as G, emu_definition_other_tables as O
    return {**F.N, **G.N, **O.N}


def tables(pat):
    return [t for t in defs.load().tables if t.address and t.axes and re.search(pat, t.category)]


def records():
    F = json.load(open(os.path.join(R, 'disassembly/maps/function_census.json')))['functions']
    use = {}
    for f in F:
        for x in f['descriptors']:
            use.setdefault(int(x if isinstance(x, str) else x['addr'], 16), []).append(int(f['entry'], 16))
    out = {}
    for a in sorted(use):
        if 0xAA000 <= a < 0xB0000:
            out.setdefault(L4(a + (12 if D.is_2d(C, a) else 8)), []).append((a, use[a]))
    return out


def geometry(t, r):
    """The axes of the definition are the axes of the record."""
    two = D.is_2d(C, r)
    real = sorted([(L4(r + 4), U2(r))] + ([(L4(r + 8), U2(r + 2))] if two else []))
    return sorted((x.address, len(x.read(C))) for x in t.axes if x.address) == real


def scale(t, r):
    """(factor, offset) between the value the code works out and the number ECUFlash shows; None = flat table."""
    p = sorted(set(zip(flat(D.read_table(C, r)['values']), flat(t.read(C)))))
    if p[0][0] == p[-1][0]:
        return None
    k = (p[-1][1] - p[0][1]) / (p[-1][0] - p[0][0])
    return round(k, 5), round(p[0][1] - k * p[0][0], 3)


def _job(j):
    return j[0], P.probe(j[0], j[1], seeds=2500, want=20)


def axis_cells(ts):
    """table address -> [(axis name, RAM cell or None)], measured in the emulator."""
    from multiprocessing import Pool
    rec = records()
    J = {}
    for t in ts:
        for r, fs in rec.get(t.address, []):
            for f in fs:
                J.setdefault(f, []).append(r)
    with Pool(6) as p:
        res = dict(p.imap_unordered(_job, sorted(J.items())))
    out = {}
    for t in ts:
        for r, fs in rec.get(t.address, []):
            best = max((res[f][r] for f in fs), key=lambda v: v['hit'])
            if not best['hit']:
                continue
            row = []
            for i in range(1 + D.is_2d(C, r)):
                a = L4(r + 4 + 4 * i)
                nm = next((x.name for x in t.axes if x.address == a), '?')
                q = [k for k in sorted(best['ax'][i], key=lambda k: -best['ax'][i][k]) if k != '*' and best['ax'][i][k] >= max(2, .25 * best['hit'])]
                q = q or (best.get('dep') or [[], []])[i]
                q = [k for k in q if k in NAME][:1] or q[:1]
                row.append((nm, q[0] if q else None))
            out[t.address] = row
    return out


def idle_list():
    s = open(os.path.join(R, 'docs/tables-without-effect.md')).read()
    out = {int(x, 16) for x in re.findall(r'0x0?([0-9A-F]{5})\b', s)}
    for a, b in re.findall(r'`0x0?([0-9A-F]{5})`\.\.`0x0?([0-9A-F]{5})`', s):
        out |= set(range(int(a, 16), int(b, 16) + 1))
    return out


def build(pat, notes):
    """notes: address -> (what it is read or compared with, 'yes' / 'no', remark). Returns (rows, problems)."""
    ts = tables(pat)
    rec, cells, uses = records(), axis_cells(ts), CU.collect(0x4000, 0xC0000)
    dead = idle_list()
    rows, bad, n = [], [], dict(record=0, list=0)
    for t in ts:
        a, note = t.address, notes.get(t.address)
        if a in rec:
            n['record'] += 1
            r = rec[a][0][0]
            got = cells.get(a)
            text = ' x '.join(f'`[{c}]` {NAME.get(c, "")}'.strip() if c else 'worked out' for _, c in got) if got else 'never looked up'
            if not note:
                if not geometry(t, r):
                    bad.append((hex(a), 'axes differ'))
                for nm, c in got or []:
                    if c and not re.search(WANT.get(NAME.get(c, ''), '^$'), nm or ''):
                        bad.append((hex(a), nm, c))
            fits, remark = (note[1], note[2]) if note else ('yes', '')
            text = note[0] or text if note else text
        else:
            n['list'] += 1
            if not note:
                bad.append((hex(a), t.name, 'no note'))
                continue
            text, fits, remark = note
            for c in re.findall(r'\[(\w{4})\]', text):
                if not any(c in s for b in range(a, a + 48, 2) for s in uses.get(b, {}).values()):
                    bad.append((hex(a), c, 'not in the code'))
        if a in dead and 'no effect' not in remark:
            remark = (remark + '; ' if remark else '') + 'no effect today'
        rows.append(f'| `0x{a:06X}` | {t.name.strip("_")} | {text} | {fits} | {remark} |')
    return rows, bad, n


def scales(pat):
    rec = records()
    return {t.address: scale(t, rec[t.address][0][0]) for t in tables(pat) if t.address in rec and geometry(t, rec[t.address][0][0])}


def write(tag, rows, path='docs/definition-names-checked.md'):
    p = os.path.join(R, path)
    s = open(p).read()
    a, b = f'<!-- {tag} -->\n', f'<!-- end {tag} -->'
    i, j = s.index(a) + len(a), s.index(b)
    open(p, 'w').write(s[:i] + '| Address | Name in ECUFlash | Read or compared with | Name fits | Remark |\n|---|---|---|---|---|\n' + '\n'.join(rows) + '\n' + s[j:])
