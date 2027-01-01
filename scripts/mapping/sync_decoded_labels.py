#!/usr/bin/env python3
"""Apply labels for DECODED functions and re-settled RAM cells to the Ghidra import.

    python scripts/mapping/sync_decoded_labels.py            # report only
    python scripts/mapping/sync_decoded_labels.py --apply    # rewrite the two .java files

INPUT: disassembly/maps/decoded_labels.json -- one record per address whose meaning
was settled by a byte-level trace (a batch of the function programme,
docs/analysis-plan.md Part 1). Each record:

    {"address": "0x0BE800", "kind": "function" | "ram" | "rom",
     "name": "float_hysteresis_comparator",
     "comment": "one-line contract, from the trace",
     "trace": "disassembly/analysis/helpers_arith_trace.txt",
     "item": 107}

WHAT IT DOES TO ImportAE5L600L.java (address-keyed, matched on the PARSED address --
the same address is written 0xAD090, 0x0AD090L, 0x000AD090 in that file; text-keyed
edits have silently missed labels four times, corrections item 93):
  1. Removes EVERY existing `count += labelComment(ADDR, ...)` / `count += label(ADDR, ...)`
     statement at a record's address. Those names were claims; the record is the
     decoded replacement. (Several addresses carried two contradictory labels:
     0x00317C had interrupt_priority_set AND irq_level_set.)
  2. Writes one statement per record into a managed block placed LAST in run(), so its
     name is the primary label and its comment the one that sticks (labelComment =
     createLabel(..., primary=true) + setEOLComment; the last call wins).

AND TO RetireStaleLabels.java: every removed (address, name) whose name differs from
the record's goes into a managed drop() block, because deleting a statement does not
unlabel a program that was already imported (CLAUDE.md, "labels are ADDITIVE").

Idempotent: re-running produces the same files. A removed statement is recorded in
the managed retire block, so a second run still retires it.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, '..', '..'))
JAVA = os.path.join(REPO, 'disassembly', 'ghidra', 'ImportAE5L600L.java')
RETIRE = os.path.join(REPO, 'disassembly', 'ghidra', 'RetireStaleLabels.java')
SPEC = os.path.join(REPO, 'disassembly', 'maps', 'decoded_labels.json')

BEGIN = '        // >>> BEGIN decoded labels (sync_decoded_labels.py) -- do not hand-edit >>>'
END = '        // <<< END decoded labels <<<'
ANCHOR = '        printf("ImportAE5L600L: Applied %d labels/comments.\\n", count);'
# The decoded statements live in their own methods: a JVM method is capped at 64 KB of
# bytecode, and run() with every statement inline stopped compiling ("code too large").
M_BEGIN = '    // >>> BEGIN decoded label methods (sync_decoded_labels.py) -- do not hand-edit >>>'
M_END = '    // <<< END decoded label methods <<<'
M_ANCHOR = '    private int label(long addr, String name) {'
CHUNK = 300

R_BEGIN = '        // >>> BEGIN retired by sync_decoded_labels.py -- do not hand-edit >>>'
R_END = '        // <<< END retired by sync_decoded_labels.py <<<'

STMT = re.compile(r'^[ \t]*count \+= label(?:Comment)?\(\s*(0x[0-9A-Fa-f]+)L?\s*,\s*"([^"]*)"', re.M)


def statement_end(text, i):
    """Index just past the `);` that ends the statement starting at i (string-aware)."""
    j = text.index('(', i) + 1
    depth, in_str = 1, False
    while j < len(text):
        c = text[j]
        if in_str:
            if c == '\\':
                j += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0:
                k = text.index(';', j) + 1
                if k < len(text) and text[k] == '\n':
                    k += 1
                return k
        j += 1
    raise ValueError(f'unterminated statement at {i}')


def strip_block(text, begin, end):
    if begin not in text:
        return text, ''
    a = text.index(begin)
    b = text.index(end, a) + len(end)
    if b < len(text) and text[b] == '\n':
        b += 1
    return text[:a] + text[b:], text[a:b]


def jstr(s):
    return s.replace('\\', '\\\\').replace('"', '\\"')


def wrap(comment, width=96):
    """Java string concatenation across lines."""
    words, lines, cur = comment.split(' '), [], ''
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur + ' ')
            cur = w
        else:
            cur = f'{cur} {w}' if cur else w
    lines.append(cur)
    out = '            "' + jstr(lines[0]) + '"'
    for ln in lines[1:]:
        out += '\n            + "' + jstr(ln) + '"'
    return out


def pool_sizes(java):
    """Upper estimate of the constants each class of the script needs (a JVM class file holds at most 65,535): two per string, two per number."""
    parts = re.split(r'(?=\n    private class DecodedLabels\d+ \{)', java)
    tail = parts[-1].split(M_END, 1)
    parts = [parts[0] + (tail[1] if len(tail) > 1 else '')] + parts[1:-1] + [tail[0]] if len(parts) > 1 else parts
    out = []
    for t in parts:
        t = re.sub(r'"\s*\+\s*"', '', t)
        out.append(2 * len(set(re.findall(r'"((?:[^"\\\n]|\\.)*)"', t))) + 2 * len(set(re.findall(r'\b0x[0-9A-Fa-f]+L?\b', t))) + 500)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--apply', action='store_true')
    args = ap.parse_args()

    spec = json.load(open(SPEC))['records']
    recs = {int(r['address'], 16): r for r in spec}

    java = open(JAVA, encoding='utf-8').read()
    java, old_call = strip_block(java, BEGIN, END)
    java, old_methods = strip_block(java, M_BEGIN, M_END)
    old_managed = old_call + old_methods
    retire_src = open(RETIRE, encoding='utf-8').read()
    retire_src, old_block = strip_block(retire_src, R_BEGIN, R_END)
    retired = set()
    for m in re.finditer(r'drop\((0x[0-9A-Fa-f]+)L, "([^"]+)"\)', old_block):
        retired.add((int(m.group(1), 16), m.group(2)))
    # A name this tool itself applied in an earlier run, and a later batch renamed (or
    # dropped), is just as stale in an already-imported program: retire it too.
    for m in STMT.finditer(old_managed or ''):
        a, n = int(m.group(1), 16), m.group(2)
        if n != recs.get(a, {}).get('name'):
            retired.add((a, n))

    # 1. remove existing statements at record addresses
    removed = []
    out, pos = [], 0
    for m in STMT.finditer(java):
        a = int(m.group(1), 16)
        if a not in recs or m.start() < pos:
            continue
        line_start = java.rfind('\n', 0, m.start()) + 1
        end = statement_end(java, m.start())
        out.append(java[pos:line_start])
        pos = end
        removed.append((a, m.group(2)))
    out.append(java[pos:])
    java = ''.join(out)
    for a, n in removed:
        if n != recs[a]['name']:
            retired.add((a, n))

    # 2. managed block, last in run()
    if ANCHOR not in java:
        sys.exit('anchor printf not found in ImportAE5L600L.java')
    if M_ANCHOR not in java:
        sys.exit('label() helper not found in ImportAE5L600L.java')
    stmts = []
    for a in sorted(recs):
        r = recs[a]
        tag = '[DECODED]' if r['kind'] == 'function' else '[TRACED]'
        c = f"{tag} {r['comment']} Trace: {os.path.basename(r['trace'])} (corrections item {r['item']})."
        lit = f'0x{a:08X}L'
        stmts.append(f'        count += labelComment({lit}, "{jstr(r["name"])}",\n{wrap(c)});')
    chunks = [stmts[i:i + CHUNK] for i in range(0, len(stmts), CHUNK)]
    call = [BEGIN,
            '        // One label per address whose meaning a byte-level trace settled (function',
            '        // programme, docs/analysis-plan.md Part 1). Placed last so these names are',
            '        // primary. Source: disassembly/maps/decoded_labels.json. The statements are',
            '        // in the nested classes DecodedLabelsN below: a JVM method is limited to 64 KB of',
            '        // bytecode and a class to 65,535 constants; every nested class has its own pool.']
    call += [f'        count += new DecodedLabels{i}().apply();' for i in range(len(chunks))]
    call.append(END)
    java = java.replace(ANCHOR, '\n'.join(call) + '\n' + ANCHOR, 1)
    meth = [M_BEGIN]
    for i, ch in enumerate(chunks):
        meth.append(f'    private class DecodedLabels{i} {{')
        meth.append('        int apply() {')
        meth.append('        int count = 0;')
        meth += ch
        meth.append('        return count;')
        meth.append('        }')
        meth.append('    }')
        meth.append('')
    meth.append(M_END)
    java = re.sub(r'\n\n+(?=' + re.escape(M_ANCHOR) + ')', '\n\n', java)
    java = java.replace(M_ANCHOR, '\n'.join(meth) + '\n\n' + M_ANCHOR, 1)

    # 3. retire block
    rl = [R_BEGIN,
          '        // Names removed from ImportAE5L600L.java because a decoded trace replaced',
          '        // them (disassembly/maps/decoded_labels.json; corrections item 107 onward).']
    for a, n in sorted(retired):
        rl.append(f'        n += drop(0x{a:08X}L, "{jstr(n)}");')
    rl.append(R_END)
    r_block = '\n'.join(rl) + '\n'
    # Anchor on the summary line at the END of run(). (The old fallback, the first println in
    # the file, sat inside drop() and put the block where `n` is out of scope.)
    m = re.search(r'\n[ \t]*println\(\s*"RetireStaleLabels: removed', retire_src)
    anchor_i = retire_src.rfind('\n', 0, m.start() + 1) + 1 if m else None
    if anchor_i is None:
        sys.exit('no println anchor in RetireStaleLabels.java')

    print(f'records: {len(recs)}  ({sum(1 for r in recs.values() if r["kind"] == "function")} functions)')
    print(f'existing statements removed at record addresses: {len(removed)}')
    print(f'names retired (managed block total): {len(retired)}')
    for a, n in sorted(retired):
        print(f'   0x{a:06X}  {n}  ->  {recs.get(a, {}).get("name", "?")}')
    if not args.apply:
        print('\n(report only; --apply writes both files)')
        return
    retire_src = retire_src[:anchor_i] + r_block + retire_src[anchor_i:]
    total = len(re.findall(r'^\s*n \+= drop\(', retire_src, re.M))
    retire_src = re.sub(r'removed " \+ n \+ " of \d+ stale', f'removed " + n + " of {total} stale', retire_src)
    big = max(pool_sizes(java))
    print('constants in the largest class (estimate, limit 65535):', big)
    if big > 60000:
        sys.exit('ImportAE5L600L.java would not compile: too many constants in one class')
    open(JAVA, 'w', encoding='utf-8', newline='\n').write(java)
    open(RETIRE, 'w', encoding='utf-8', newline='\n').write(retire_src)
    print('wrote', JAVA, 'and', RETIRE)


if __name__ == '__main__':
    main()
