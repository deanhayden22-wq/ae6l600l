#!/usr/bin/env python3
"""Who writes and who reads each RAM cell: the cell labels against the code (plan row 902)

    python3 scripts/trace/cell_writers.py [--save F | --load F] [--list] [--control N]

Every function is searched and run (ram_writers.collect).  Each RAM record of decoded_labels.json is then read for
  writer   "written by 0x..", "writer 0x..", "Stored .. in 0x.." : the store must be seen in that function, or one it calls or is called by
  reader   "read by 0x..", "used by 0x.."                       : the same for a load
  only-w   "written only by 0x.."                               : no other function may hold a store to it
  named    any other function address in the comment             : a store or a load
  none-w   "no writer", "never written", "no store"             : no store may be seen anywhere
  none-r   "never read", "no reader", "written only"            : no load may be seen anywhere
A run uses made-up arguments, so a store seen only in a run can be false; each disagreement is a line to read, not an error.
"""
import argparse, bisect, collections, json, os, re, sys
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(R_, 'scripts', 'trace'), os.path.join(R_, 'scripts'), os.path.join(R_, 'scripts', 'mapping')]
import ram_writers as W             # noqa: E402

CEN = json.load(open(os.path.join(R_, 'disassembly/maps/function_census.json')))['functions']
EN = sorted((int(f['entry'], 16), int(f['end'], 16)) for f in CEN); ES = [e for e, _ in EN]
CALL = {int(f['entry'], 16): {int(x, 16) for x in f['callees']} for f in CEN}
CALR = collections.defaultdict(set)
for a_, t_ in CALL.items():
    for q in t_: CALR[q].add(a_)


def fn(a):
    i = bisect.bisect_right(ES, a) - 1
    return ES[i] if i >= 0 and a <= EN[i][1] + 2 else None


def claims(c):
    """[(kind, [addresses])] out of one comment"""
    out = []
    A = r'((?:(?:0x)?0[0-9A-F]{5}(?:,| and| /|/)? ?)+)'
    for k, p in (('writer', r'(?i)(?:written (?:only )?by|writers?:?|stored by|set by|made by|Stored through a pointer or index in|stored in) (?:only )?' + A),
                 ('reader', r'(?i)(?:read (?:only )?by|used by|readers?:?) (?:only )?' + A)):
        for m in re.findall(p, c): out.append((k, [int(x, 16) for x in re.findall(r'0[0-9A-F]{5}', m.replace('0x', ''))]))
    if re.search(r'(?i)no writer|never written|no store (?:was )?found|nothing writes', c): out.append(('none-w', []))
    if re.search(r'(?i)never read|no reader|written only(?! (?:by|while|on|when))|nothing reads', c): out.append(('none-r', []))
    m = re.search(r'(?i)(?:written only|only writer[^.;]{0,20}|stored only|set only) (?:by |is |in )?((?:(?:0x)?0[0-9A-F]{5}[^.;]{0,12})+)', c)
    if m: out.append(('only-w', [int(x, 16) for x in re.findall(r'0[0-9A-F]{5}', m[0].replace('0x', ''))]))
    done = {q for _, l in out for q in l}
    rest = [int(x, 16) for x in re.findall(r'0x(0[0-9A-F]{5})\b', c)]
    rest = [q for q in rest if q not in done and fn(q)]
    if rest: out.append(('named', rest))
    return out


def main():
    ap = argparse.ArgumentParser()
    for o in ('--save', '--load'): ap.add_argument(o)
    ap.add_argument('--list', action='store_true'); ap.add_argument('--control', type=int, default=0)
    a = ap.parse_args()
    if a.load: raw = json.load(open(a.load))
    else:
        raw = [{f'{x:04X}': sorted(v) for x, v in d.items()} for d in W.collect(seeds=8, steps=2000, workers=5)]
        if a.save: json.dump(raw, open(a.save, 'w'))
    rd, ws, wr = ({int(k, 16): {e for e, _ in v} for k, v in d.items()} for d in raw)
    rec = [r for r in json.load(open(os.path.join(R_, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'ram']
    cnt, bad = collections.Counter(), []
    for i, r in enumerate(rec):
        x = int(r['address'], 16) & 0xFFFF; y = int(rec[(i + a.control) % len(rec)]['address'], 16) & 0xFFFF
        S = {'writer': ws.get(y, set()) | wr.get(y, set()), 'reader': rd.get(y, set())}
        made = bool(re.search(r'\(item 44[4-9]\)$', r['comment']))
        S['named'] = S['writer'] | S['reader']
        for k, ad in claims(r['comment']):
            if k in ('none-w', 'none-r'):
                s = ws.get(y, set()) if k == 'none-w' else S['reader']
                ok = not s; q = s
                cnt[k, 'agrees' if ok else 'DIFFERS', made] += 1
                if not ok: bad.append((k, r, sorted(s)))
                continue
            if k == 'only-w':       # every function with a store at a known address must be one of those named, or a helper of one
                near = set()
                for t in ad: f = fn(t) or t; near |= {f} | CALL.get(f, set()) | CALR[f]
                s = ws.get(y, set()) - near
                cnt[k, 'agrees' if not s else 'DIFFERS', made] += 1
                if s: bad.append((k, r, sorted(s)))
                continue
            for t in ad:
                f = fn(t) or t; near = {f} | CALL.get(f, set()) | CALR[f]
                for u in list(CALL.get(f, ())): near |= CALL.get(u, set())
                ok = bool(near & S[k]); cnt[k, 'agrees' if ok else 'DIFFERS', made] += 1
                if not ok: bad.append((k + ' %06X' % t, r, sorted(S[k])))
    print('%d RAM cell labels' % len(rec))
    for k in ('writer', 'reader', 'none-w', 'none-r', 'named', 'only-w'):
        print('  %-7s written by hand: %4d agree, %3d differ     made by the label script: %5d agree, %3d differ' % (k, *(cnt[k, s, m] for m in (False, True) for s in ('agrees', 'DIFFERS'))))
    if a.list:
        for k, r, s in bad: print('  %-14s %s %-34s seen: %-40s | %s' % (k, r['address'][-4:], r['name'][:34], ' '.join('%05X' % q for q in s[:6]) or '-', r['comment'][:230]))


if __name__ == '__main__': main()
