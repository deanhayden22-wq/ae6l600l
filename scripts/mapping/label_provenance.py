"""Classify every Ghidra label by how much evidence stands behind it.

    python scripts/mapping/label_provenance.py            # report
    python scripts/mapping/label_provenance.py --apply    # stamp the class into
                                                          # each label's comment

WHY THIS EXISTS
A Ghidra label is asserted as fact. Nothing in the listing distinguishes a name
proven by decoding bytes from one somebody guessed, so a session that does not
re-derive everything from scratch treats them alike -- and then builds a
conclusion on a guess. That has happened repeatedly:

  * 106 labels asserted an ISR dispatch table that does not exist (item 91)
  *   5 put float/descriptor names on six-instruction byte flag readers (item 92)
  *   "ol_enrichment_accum" drove an inference that the consumer trace then
      contradicted (item 95)
  * 48 invented "Map Switching *" names have zero support in the definition XMLs

corrections.md records every fix, but it is 95 items long and nobody reads it
before trusting a label in the listing. This tool moves the warning to where the
wrong conclusion actually forms: the comment attached to the label.

THE FOUR CLASSES
  DECODED     a function entry whose BODY is at least 90% present, instruction
              by instruction, in verifier-checked files (function_census.json
              traced_pct). Added 2026-11-27 (corrections item 107) because
              TRACED turned out to mean far less than it reads: 336 of 489
              TRACED function labels had no body on file (item 105).
  TRACED      the address STRING appears in a verifier-checked file under
              disassembly/analysis/. A call-site mention qualifies, so for a
              function this does NOT mean the body was decoded.
  CITED       appears in docs/corrections.md but in no analysis file. Somebody
              reasoned about it and wrote it down; no byte-level check.
  UNVERIFIED  appears in neither. The name is the ONLY artefact. Treat as a
              hypothesis, never as a premise.

None of these means the NAME is right -- TRACED means the address was decoded,
not that the identity was proven. See CLAUDE.md on VERIFIED-BOTH for the same
distinction on the table side.
"""
import argparse
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, '..', '..'))
JAVA = os.path.join(REPO, 'disassembly', 'ghidra', 'ImportAE5L600L.java')
ANALYSIS = os.path.join(REPO, 'disassembly', 'analysis', '*.txt')
CORRECTIONS = os.path.join(REPO, 'docs', 'corrections.md')

TAGS = ('[DECODED]', '[TRACED]', '[CITED]', '[UNVERIFIED]')
CENSUS = os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')


def decoded_entries():
    """Census function entries whose body is >= 90% in verified files that ANALYSE it.

    A *_raw.txt listing dump does not count: it proves the bytes were listed, not that
    anyone worked out what the function does (corrections item 108 -- 66 legacy names
    were being stamped [DECODED] on the strength of a raw dump alone)."""
    import json
    try:
        with open(CENSUS) as fh:
            return {int(f['entry'], 16) for f in json.load(fh)['functions']
                    if f.get('analysed_pct', f['traced_pct']) >= 90}
    except (OSError, ValueError, KeyError):
        return set()


def corpora():
    traced = ''
    for f in glob.glob(ANALYSIS):
        traced += open(f, encoding='utf-8', errors='replace').read().upper()
    cited = open(CORRECTIONS, encoding='utf-8', errors='replace').read().upper()
    return windows(traced), windows(cited)


def windows(text):
    """Every run of 5, 6 or 8 hex digits that occurs in the text, as a set.  `form in windows(text)` gives the same answer
    as `form in text` for the three address forms below, without a search through 50 MB for each of 18,000 labels."""
    out = set()
    for run in set(re.findall(r'[0-9A-F]{5,}', text)):
        for n in (5, 6, 8):
            out.update(run[i:i + n] for i in range(len(run) - n + 1))
    return out


def classify(addr, traced, cited, decoded=frozenset()):
    forms = ('%06X' % addr, '%08X' % addr, '%05X' % addr)
    if addr in decoded:
        return 'DECODED'
    if any(f in traced for f in forms):
        return 'TRACED'
    if any(f in cited for f in forms):
        return 'CITED'
    return 'UNVERIFIED'


CALL = re.compile(r'labelComment\((0x[0-9A-Fa-f]+)L?,\s*"([^"]+)",\s*\n?\s*"')


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--apply', action='store_true',
                    help='stamp the class into each comment (idempotent)')
    args = ap.parse_args()

    src = open(JAVA, encoding='utf-8', errors='replace').read()
    traced, cited = corpora()
    decoded = decoded_entries()

    counts = {'DECODED': 0, 'TRACED': 0, 'CITED': 0, 'UNVERIFIED': 0}
    seen = {}
    for m in re.finditer(r'labelComment\((0x[0-9A-Fa-f]+)L?,\s*"([^"]+)"', src):
        a = int(m.group(1), 16)
        if a not in seen:
            seen[a] = classify(a, traced, cited, decoded)
    for c in seen.values():
        counts[c] += 1

    total = len(seen)
    print('labelled addresses: %d' % total)
    for k in ('DECODED', 'TRACED', 'CITED', 'UNVERIFIED'):
        print('  %-11s %5d  %4.0f%%' % (k, counts[k], 100.0 * counts[k] / total))
    print()
    print('UNVERIFIED means the name is the only artefact -- no decoded trace and')
    print('no mention in corrections.md. Treat those as hypotheses.')

    if not args.apply:
        print('\n(report only; pass --apply to stamp the class into each comment)')
        return

    # Stamp the class as the first token of the comment. Idempotent: an existing
    # tag is replaced, so re-running after new analysis upgrades the class.
    def repl(m):
        a = int(m.group(1), 16)
        tag = '[%s] ' % seen.get(a, 'UNVERIFIED')
        return m.group(0) + tag

    out, n = CALL.subn(repl, src)
    for t in TAGS:
        out = out.replace(t + ' ' + t + ' ', t + ' ')
        out = re.sub(re.escape(t) + r' (' + '|'.join(re.escape(x) for x in TAGS) + r') ',
                     t + ' ', out)
    open(JAVA, 'w', encoding='utf-8').write(out)
    print('\nstamped %d label comments' % n)


if __name__ == '__main__':
    main()
