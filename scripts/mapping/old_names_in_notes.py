#!/usr/bin/env python3
"""Mark names in the older notes that a later byte-level trace replaced (item 438).

    python3 scripts/mapping/old_names_in_notes.py            # report
    python3 scripts/mapping/old_names_in_notes.py --apply    # write the block at the top of each note
    python3 scripts/mapping/old_names_in_notes.py --check    # exit 1 if a block is out of date

An old name counts only if the note ties it to its address: the name and the address stand on one line at least once.
Sources: the retired pairs in disassembly/ghidra/RetireStaleLabels.java, the settled names in
disassembly/maps/decoded_labels.json.  Notes = disassembly/analysis/*.txt that are not *_trace.txt or *_raw.txt."""
import collections, glob, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BEGIN, END = '[NAMES REPLACED SINCE THIS NOTE WAS WRITTEN]', '[END OF REPLACED NAMES]'


# cells the older notes most often take for something else; listed in every note that mentions them, whatever name it used
CORE = """4130 61CC 620C 6350 6354 6364 63F8 64D8 62DC 6254 653C 65C0 65F6 65FC 6624 67EC 6898 69F0 69FC 6C48 726C 7448 76D4
77BC 77C8 7F60 90A8 43FC 40C8""".split()


# verify_disasm_v2.py accepts one known exception here by its line number, so nothing may move: the block goes to the end
AT_END = {'clol_gap_closure.txt'}
POINTER = '  (names replaced since: see the end of this file)'


def names():
    rec = json.load(open(os.path.join(ROOT, 'disassembly/maps/decoded_labels.json')))['records']
    now = {int(r['address'], 16): r['name'] for r in rec}
    old = collections.defaultdict(set)
    src = open(os.path.join(ROOT, 'disassembly/ghidra/RetireStaleLabels.java')).read()
    for a, n in re.findall(r'(0x[0-9A-Fa-f]+)L?"?\s*,\s*"([^"]+)"', src):
        a = int(a, 16)
        if now.get(a, n) != n and len(n) > 5:
            old[n].add(a)
    return now, old


def body(text):
    if '\n' + BEGIN in text:
        return text[:text.index('\n' + BEGIN)].replace(POINTER, '', 1)
    if text.startswith(BEGIN):
        return text[text.index(END) + len(END):].lstrip('\n')
    return text


def pairs(text, old):
    words = collections.defaultdict(set)
    for line in text.split('\n'):
        w = {x for x in re.findall(r'[A-Za-z_][A-Za-z0-9_]{5,}', line) if x in old}
        if not w:
            continue
        nums = {int(x, 16) for x in re.findall(r'(?:0x)?([0-9A-Fa-f]{4,8})(?![0-9A-Za-z_])', line)}
        for x in w:
            for a in old[x]:
                if a in nums or a & 0xFFFFFF in nums or (a >> 16 == 0xFFFF and a & 0xFFFF in nums):
                    words[x].add(a)
    return sorted((a, n) for n, s in words.items() for a in s)


def core(text):
    return [a for a in (0xFFFF0000 | int(c, 16) for c in CORE) if re.search(r'FFFF%04X|\[%04X\]' % (a & 0xFFFF, a & 0xFFFF), text, re.I)]


def docs(now, old, write):
    """docs/*.md: `[ADDR]` oldname or `0xADDR` oldname, side by side -> the settled name.  History files are left alone."""
    n = 0
    for f in sorted(glob.glob(os.path.join(ROOT, 'docs/**/*.md'), recursive=True)):
        rel = os.path.relpath(f, ROOT)
        if re.search(r'corrections|exploration|code_chase|analysis-plan|open-holes|renames|pipeline-plan|verification-status', rel):
            continue
        text = open(f, encoding='utf-8', newline='').read()

        def sub(m):
            nonlocal n
            a = int(m[2], 16)
            a |= 0xFFFF0000 if len(m[2]) == 4 else 0
            if a in old.get(m[4], ()) and a in now:
                n += 1
                return m[1] + m[3] + now[a]
            return m[0]
        new = re.sub(r'(`\[?(?:0x)?([0-9A-Fa-f]{4,8})\]?`)((?: \((?:high|low) byte\))?(?: \| | ))([A-Za-z_][A-Za-z0-9_]{5,})(?![A-Za-z0-9_])', sub, text)
        if write and new != text:
            open(f, 'w', encoding='utf-8', newline='').write(new)
    return n


def block(ps, cs, now):
    out = [BEGIN, 'The text below is older than these names.  Where they disagree, the settled name and its trace win.']
    for a, n in ps:
        out.append('  %-10s %-40s now %s' % ('0x%06X' % a if a >> 16 != 0xFFFF else '[%04X]' % (a & 0xFFFF), n, now.get(a, '(no name)')))
    if cs:
        out.append('Main cells this note mentions, as settled now (the note may read them differently):')
        out += ['  [%04X] %s' % (a & 0xFFFF, now.get(a, '(no name)')) for a in cs]
    return '\n'.join(out + [END, '', ''])


def join(name, blk, b):
    if not blk:
        return b
    if name in AT_END:
        first, rest = b.split('\n', 1)
        return first + POINTER + '\n' + rest + '\n' + blk
    return blk + b


def notes():
    return [f for f in sorted(glob.glob(os.path.join(ROOT, 'disassembly/analysis/*.txt'))) if not re.search(r'_(trace|raw)\.txt$', f)]


def main():
    now, old = names()
    stale = total = 0
    for f in notes():
        text = open(f, encoding='utf-8', newline='').read()
        b = body(text)
        ps = pairs(b, old)
        cs = core(b)
        new = join(os.path.basename(f), block(ps, cs, now) if ps or cs else '', b)
        total += len(ps)
        if new != text:
            stale += 1
            if '--apply' in sys.argv:
                open(f, 'w', encoding='utf-8', newline='').write(new)
        if '--check' not in sys.argv:
            print('%4d  %s' % (len(ps), os.path.basename(f)))
    d = docs(now, old, '--apply' in sys.argv)
    stale += d
    print(f'{d} old names next to their address in docs/', 'replaced' if '--apply' in sys.argv else 'found')
    print(f'{len(notes())} notes, {total} replaced names, {stale} blocks ' + ('written' if '--apply' in sys.argv else 'out of date'))
    return 1 if stale and '--check' in sys.argv else 0


if __name__ == '__main__':
    sys.exit(main())
