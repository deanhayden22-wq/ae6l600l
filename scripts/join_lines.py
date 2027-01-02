#!/usr/bin/env python3
"""Rehearse the merge of the overnight lines in a throwaway copy.  The repo itself is not changed: no branch, index, commit or file of it is touched.

    git fetch origin, then
    python3 scripts/join_lines.py NEW_EMPTY_FOLDER                  origin/main, then the newest branch of each line
    python3 scripts/join_lines.py NEW_EMPTY_FOLDER REF REF [...]    these, in merge order
    ... --hand FOLDER                                               files that a person settled, under their path in the repo; used where nothing below fits (item 1776)
    python3 scripts/join_lines.py --tips                            only list the ends of all lines not in origin/main yet, oldest first, and the
                                                                    scripts that two of them wrote under one name
    python3 scripts/join_lines.py --twice                           item numbers that stand for two texts and plan rows two items answer (item 1776)

Makes a clone without the big car logs in the folder, merges the lines there one after the other and settles the clashes like this:
  corrections.md, the other pages and the traces          both sides kept; a line both sides changed is printed, so that a person can choose
  analysis-plan.md                                       both sides kept, a row that is there twice kept once (the done one)
  decoded_labels.json                                    joined address by address; where two lines renamed the same one, the later line wins
  ImportAE5L600L.java                                    made again by sync_decoded_labels.py and label_provenance.py
  RetireStaleLabels.java                                 the lists of all lines added up (taking one line's file would lose the others' entries), then the same two tools
  verification-status.*, function_census.json            the later line's, then verification-status made again
  car-log-list.md, logcfg_car_groups.txt                 made again by car_log_groups.py; keeping both sides once left rows there twice (item 1776)
  a script of scripts/trace/ that two lines wrote         the later line's whole file, named at the end so that a person looks at the other one (item 1776)
Then run scripts/check.sh in the folder.  Look at the printed lines, then do the same by pull request."""
import collections, functools, json, os, re, subprocess, sys, tempfile
LANES = ('', 'tandem-', 'lane3-', 'lane4-'); MADE = ('docs/verification-status.json', 'docs/verification-status.md', 'disassembly/maps/function_census.json')   # as in check_lines.py (item 971)


# named in two lines on its own: here the earlier line says what the cell does, the later one mostly repeats the address (item 1163)
EARLIER = {'0xFFFF%04X' % x for x in [0x7450, 0x7451, 0x7453, 0x6BD4, 0x8CCC, 0x7D0A, 0xA188, *range(0xA30C, 0xA326)]}

def git(*a, ok=True):
    r = subprocess.run(('git',) + a, capture_output=True)
    if ok and r.returncode: sys.exit(f'git {" ".join(a)}: {r.stderr.decode().strip()}')
    return r.stdout.decode(errors='replace')


def union(a, base, b):
    with tempfile.TemporaryDirectory() as d:
        p = [os.path.join(d, n) for n in 'abc']
        for f, s in zip(p, (a, base, b)): open(f, 'w').write(s)
        return subprocess.run(['git', 'merge-file', '--union', '-p', *p], capture_output=True).stdout.decode()


def newest():
    R = [l.split() for l in git('for-each-ref', '--sort=-committerdate', '--format=%(refname:short) %(committerdate:unix)', 'refs/remotes/origin').splitlines()]; R = [r for r, t in R if re.search(r'-2027-01-\d\d$', r)]
    return [x for x in (next((r for r in R if (r[7:].startswith(l) if l else not r[7:].startswith(LANES[1:]))), None) for l in LANES) if x]


def tips():
    """Every end of an unmerged dated branch: not in origin/main and not contained in another one.  One branch of several at the same commit."""
    R = [l.split() for l in git('for-each-ref', '--sort=committerdate', '--no-merged', 'origin/main', '--format=%(refname:short) %(objectname)', 'refs/remotes/origin').splitlines()]
    R = {h: r for r, h in R if re.search(r'-20\d\d-\d\d-\d\d$', r)}; keep = set(git('merge-base', '--independent', *R).split()) if R else set()
    return [r for h, r in R.items() if h in keep]


def same_name(L):
    """Files other than pages, traces and labels that two lines changed in different ways: join_lines cannot settle these."""
    at = {}
    for r in L:
        for l in git('diff', '--raw', '--abbrev=40', git('merge-base', 'origin/main', r).strip(), r).splitlines():
            x, p = l.split('\t')[:2]; at.setdefault(p, {})[r] = x.split()[3]
    text = lambda p: p == LAB or p in LATER or p.startswith(('docs/', 'CLAUDE.md', 'scripts/README')) and p.endswith('.md') or p.startswith('disassembly/analysis/') and p.endswith('.txt')
    blob = functools.cache(lambda r, p: git('rev-parse', '--verify', '-q', r + ':' + p, ok=False).strip()); parted = functools.cache(lambda r, q: git('merge-base', r, q).strip())
    def both(p, r, q):      # an older copy of the same file in one line is no clash: each must have changed it since they parted
        o = blob(parted(r, q), p); return at[p][r] != at[p][q] and at[p][r] != o != at[p][q]
    return {p: list(v) for p, v in at.items() if not text(p) and any(both(p, r, q) for r in v for q in v if r < q)}


def twice(L):
    """Item numbers that stand for two texts on different lines, and plan rows that two items answer."""
    item = collections.defaultdict(dict); row = collections.defaultdict(dict); words = lambda t: set(re.findall(r'[a-z0-9]{4,}', t.lower()))
    for r in L:
        for n, t in re.findall(r'(?m)^## (\d+)\. (.*)', git('show', r + ':docs/corrections.md')): item[int(n)].setdefault(t, r)
        for n, t in re.findall(r'(?m)^\| (\d+) \| \u2713 (.*)', git('show', r + ':docs/analysis-plan.md')):
            if 'already done on' not in t and (m := re.search(r'[Ii]tem (\d+)', t.split(' | ')[-1])): row[int(n)].setdefault(int(m[1]), r)
    def other(V):       # the same item with a later remark in its heading is not a second one: under half of the words shared
        V = list(V); return any(len(words(a) & words(b)) < .5 * min(len(words(a)), len(words(b))) for i, a in enumerate(V) for b in V[i + 1:])
    return {n: v for n, v in sorted(item.items()) if len(v) > 1 and other(v)}, {n: v for n, v in sorted(row.items()) if len(v) > 1}


def tidy(t):
    """A plan row that is there twice: the done one stays, then 'already done on', then the open one."""
    L = t.split('\n'); at = collections.defaultdict(list); [at[m[1]].append(i) for i, l in enumerate(L) if (m := re.match(r'\| (\d+) \|', l))]
    rank = lambda l: 0 if '✓' in l[:12] and 'already done on' not in l else 1 if '✓' in l[:12] else 2 if '⏸' in l[:12] else 3
    out = {i for v in at.values() for i in sorted(v, key=lambda i: rank(L[i]))[1:]}; return '\n'.join(l for i, l in enumerate(L) if i not in out), len(out)


HAND = sys.argv.pop(sys.argv.index('--hand') + 1) if '--hand' in sys.argv else ''; sys.argv = [x for x in sys.argv if x != '--hand']
REPO = git('rev-parse', '--show-toplevel').strip(); LAB = 'disassembly/maps/decoded_labels.json'
JAVA = ('disassembly/ghidra/ImportAE5L600L.java', 'disassembly/ghidra/RetireStaleLabels.java'); LATER = MADE + JAVA


def main(out, L):
    out = os.path.abspath(out); assert not os.path.exists(out) or not os.listdir(out), 'the folder must be new or empty'
    L = L or ['origin/main'] + newest(); L = [r for r in L if not any(q != r and git('merge-base', r, q).strip() == git('rev-parse', r).strip() for q in L)]; print('joining', ', '.join(L), flush=True)
    todo = []; sha = [git('rev-parse', r).strip() for r in L]
    def g(*a, ok=True):
        r = subprocess.run(('git', '-C', out) + a, capture_output=True)
        if ok and r.returncode: sys.exit('git %s: %s' % (' '.join(a)[:80], r.stderr.decode()[-400:]))
        return r.stdout.decode(errors='replace')
    subprocess.run(['git', 'clone', '-q', '--shared', '--no-checkout', REPO, out], check=True); g('remote', 'remove', 'origin'); g('update-ref', 'refs/remotes/origin/main', git('rev-parse', 'origin/main').strip())       # some scripts read pages from origin/main
    g('config', 'user.name', 'rehearsal'); g('config', 'user.email', 'rehearsal@localhost'); g('sparse-checkout', 'set', '--no-cone', '/*', '!/logs/*', '/logs/logcfg.txt', '/logs/logcfg_car_groups.txt'); g('checkout', '-q', '-B', 'rehearsal', sha[0])
    for r, s in zip(L[1:], sha[1:]):
        base = g('merge-base', 'HEAD', s).strip(); g('merge', '--no-commit', '--no-ff', s, ok=False); hand = g('diff', '--name-only', '--diff-filter=U').split('\n')[:-1]; print('\n%s: %d files to settle' % (r, len(hand)))
        show = lambda c, p: subprocess.run(['git', '-C', out, 'show', c + ':' + p], capture_output=True).stdout.decode()
        for p in sorted(set(hand) | {LAB}):
            f = os.path.join(out, p); a, o, b = (show(c, p) for c in ('HEAD', base, s))
            if p == LAB:
                J = [json.loads(x) for x in (a, o, b)]; A, O, B = ({x['address']: x for x in j['records']} for j in J); n = []
                for k, x in B.items():
                    if x != O.get(k):
                        if k in A and A[k] not in (O.get(k), x) and any(A[k].get(f) != x[f] and (O.get(k) or {}).get(f) not in (x[f], A[k].get(f)) for f in ('name', 'comment')): n.append('%s %s -> %s' % (k, A[k]['name'], x['name']) if A[k]['name'] != x['name'] else k + ' (same name, other comment)')
                        x0, a0 = O.get(k), A.get(k)
                        A[k] = {**x, **{f: a0[f] for f in a0 if f in x and x[f] == x0.get(f)}} if x0 and a0 else {**x, 'name': a0['name']} if a0 and k in EARLIER else x   # field by field: a new name of one line and a new comment of the other are both kept
                for k in set(O) - set(B): A.pop(k, None)
                J[0]['records'] = list(A.values()); t = json.dumps(J[0], indent=1, ensure_ascii='\\u' in a) + ('\n' if a.endswith('\n') else ''); print('   %-46s %d records, %d changed in both (the later line wins)' % (p, len(A), len(n))); [print('        ' + q) for q in n]
            elif p in LATER: t = b; print('   %-46s from the later line, made again below' % p)
            elif p.startswith(('docs/', 'CLAUDE.md', 'scripts/README')) and p.endswith('.md') or p.startswith('disassembly/analysis/') and p.endswith('.txt'):
                t = union(a, o, b); oa, ob, old = a.split('\n'), b.split('\n'), set(o.split('\n')); gone = [x for x in old if x and x not in oa and x not in ob]; print('   %-46s both sides kept; lines both sides changed: %d' % (p, len(gone)))
                if p.endswith('analysis-plan.md'): t, n = tidy(t); print('        rows that were there twice, now once: %d' % n); gone = []
                for x in gone: print('        was: ' + x[:150]); todo.append(p)
            elif HAND and os.path.exists(os.path.join(HAND, p)): t = open(os.path.join(HAND, p), encoding='utf-8', newline='').read(); print('   %-46s from the --hand folder' % p)
            elif p.startswith('scripts/trace/') and p.endswith('.py'): t = b; print('   %-46s TWO LINES WROTE THIS SCRIPT: the later line\'s is taken, look at the other' % p); todo.append(p)
            else: sys.exit('   %s needs a person: settle it in %s, put the file in a folder under the same path, start again with --hand FOLDER' % (p, f))
            open(f, 'w', encoding='utf-8', newline='').write(t); g('add', '--sparse', p)
        g('commit', '-q', '-m', 'rehearsal: ' + r)
    rows = lambda x: [q for q in x.split('\n') if 'n += drop(0x' in q]; f = os.path.join(out, JAVA[1]); t = open(f, encoding='utf-8', newline='').read(); have = set(rows(t)); more = []
    now = {'drop(0x%08XL, "%s")' % (int(x['address'], 16), x['name']) for x in json.load(open(os.path.join(out, LAB), encoding='utf-8'))['records']}
    for s in sha:
        for q in rows(subprocess.run(['git', '-C', out, 'show', s + ':' + JAVA[1]], capture_output=True).stdout.decode()):
            if q not in have and q.strip()[5:].rstrip(';') not in now: have.add(q); more.append(q)
    i = t.index('        // <<< END retired by'); open(f, 'w', encoding='utf-8', newline='').write(t[:i] + ''.join(q + '\n' for q in more) + t[i:]); print('\nRetireStaleLabels.java: %d entries of the other lines added, %d in all' % (len(more), len(have)))
    for c in (['scripts/mapping/sync_decoded_labels.py', '--apply'], ['scripts/mapping/label_provenance.py', '--apply'], ['scripts/trace/car_log_groups.py'], ['scripts/coverage_map.py']):
        r = subprocess.run([sys.executable] + c, cwd=out, capture_output=True, text=True); print('\n%s: %s' % (c[0], 'done' if not r.returncode else 'FAILED ' + r.stderr[-300:]), flush=True)
    print('\nchoose by hand, both versions stand there now: %s' % (', '.join('%s (%d)' % q for q in collections.Counter(todo).items()) or 'nothing'))
    print('now: cd %s && bash scripts/check.sh' % out)


if __name__ == '__main__' and '--twice' in sys.argv:
    I, R = twice(['origin/main'] + tips()); print('item numbers that stand for two texts: %d' % len(I)); [print('  %d\n' % n + '\n'.join('     %-52s %s' % (r[7:], t[:150]) for t, r in v.items())) for n, v in I.items()]
    print('plan rows answered by two items: %d' % len(R)); [print('  %d: ' % n + ', '.join('item %d (%s)' % (i, r[7:]) for i, r in v.items())) for n, v in R.items()]
elif __name__ == '__main__' and '--tips' in sys.argv:
    L = tips(); print('\n'.join(L)); print('\nscripts two lines wrote under one name:', *(f'\n   {p}: {", ".join(v)}' for p, v in same_name(L).items()) or ['none'])
elif __name__ == '__main__': sys.exit(print(__doc__) if len(sys.argv) < 2 else main(sys.argv[1], sys.argv[2:]))
