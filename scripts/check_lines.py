#!/usr/bin/env python3
"""Do several lines of work fit together?  Run before merging them.  Merges nothing; no branch, index or file of the repo is touched.

    python3 scripts/check_lines.py                     the newest branch of each overnight line on origin
    python3 scripts/check_lines.py REF REF [REF ...]   these, in merge order

  L1  the same item number with a different title      L2  the same row number with a different name      L3  a file made in two lines with different contents
  L4  docs/corrections.md and docs/analysis-plan.md joined in memory, both sides kept (git merge-file --union): is every item and row of every line there, once?      L5  files both sides changed, by what to do with them
  L6  disassembly/maps/decoded_labels.json: addresses two lines named differently (choose one, then sync_decoded_labels.py --apply)
"""
import collections, json, os, re, subprocess, sys, tempfile
LANES = ('', 'tandem-', 'lane3-', 'lane4-'); OK = []; MADE = ('docs/verification-status.json', 'docs/verification-status.md', 'disassembly/maps/function_census.json')


def git(*a, ok=True):
    r = subprocess.run(('git',) + a, capture_output=True)
    if ok and r.returncode: sys.exit(f'git {" ".join(a)}: {r.stderr.decode().strip()}')
    return r.stdout.decode(errors='replace')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def items(s): return [(int(n), t.strip()) for n, t in re.findall(r'^## (\d+)\. (.*)$', s, re.M)]


def rows(s): return [(int(n), re.sub(r'^[^*]*\*\*|\*\*.*$', '', t).strip()) for n, t in re.findall(r'^\| (\d+) \| ([^|]*)\|', s, re.M)]


def union(a, base, b):
    with tempfile.TemporaryDirectory() as d:
        p = [os.path.join(d, n) for n in 'abc']
        for f, s in zip(p, (a, base, b)): open(f, 'w').write(s)
        return subprocess.run(['git', 'merge-file', '--union', '-p', *p], capture_output=True).stdout.decode()


def newest():
    R = [l.split() for l in git('for-each-ref', '--sort=-committerdate', '--format=%(refname:short) %(committerdate:unix)', 'refs/remotes/origin').splitlines()]; R = [r for r, t in R if re.search(r'-2027-01-\d\d$', r)]
    return [x for x in (next((r for r in R if (r[7:].startswith(l) if l else not r[7:].startswith(LANES[1:]))), None) for l in LANES) if x]


def main(L):
    L = [r for r in L if not any(q != r and git('merge-base', r, q).strip() == git('rev-parse', r).strip() for q in L)]; print('lines, in this order: ' + ', '.join(L)); show = lambda r, f: git('show', f'{r}:{f}')
    for n, f, get in (('L1', 'docs/corrections.md', items), ('L2', 'docs/analysis-plan.md', rows)):
        D = collections.defaultdict(lambda: collections.defaultdict(list)); base = dict(get(show('origin/main', f)))
        for r in L: [D[k][t].append(r) for k, t in get(show(r, f)) if k not in base]
        bad = {k: v for k, v in D.items() if len(v) > 1}; say(n, not bad, f'{len(D)} new in {f}, same number for different things: ' + (', '.join(f'{k} ({" / ".join(t[:40] for t in v)})' for k, v in sorted(bad.items())[:8]) or 'none'))
    both = collections.Counter(); clash = []; new = collections.defaultdict(dict); pair = collections.defaultdict(set)
    for r in L:
        for l in git('ls-tree', '-r', r).splitlines(): h, p = l.split('\t'); new[p][r] = h.split()[2]
    for i, a in enumerate(L):
        for b in L[i + 1:]:
            m = git('merge-base', a, b).strip(); old = {l.split('\t')[1]: l.split('\t')[0].split()[2] for l in git('ls-tree', '-r', m).splitlines()}
            for p, v in new.items():
                x, y = v.get(a), v.get(b)
                if x and y and x != y and old.get(p) not in (x, y): (clash if p not in old else pair[p]).append((p, a, b)) if p not in old else pair[p].add((a, b))
    blob = lambda c, p: (git('ls-tree', c, p).split() + [None] * 3)[2]   # a line that only carries the file of a line before it, which has moved it since, is no clash
    clash = [c for c in clash if not any(blob(git('merge-base', r, q).strip(), c[0]) == new[c[0]][r] != new[c[0]].get(q) for r in c[1:] for q in L if q != r)]
    say('L3', not clash, 'made in two lines with different contents: ' + (', '.join(sorted({p for p, a, b in clash})) or 'none'))
    for f, get in (('docs/corrections.md', items), ('docs/analysis-plan.md', rows)):
        s = show(L[0], f); want = collections.Counter({k: 1 for r in L for k, _ in get(show(r, f))})
        for i, r in enumerate(L[1:], 1): base = max((git('merge-base', r, q).strip() for q in L[:i]), key=lambda c: int(git('rev-list', '--count', c))); s = union(s, show(base, f), show(r, f))
        have = collections.Counter(k for k, _ in get(s)); miss = sorted(k for k in want if k not in have); most = collections.Counter()
        for r in L: most |= collections.Counter(j for j, _ in get(show(r, f)))
        twice = sorted(k for k, n in have.items() if n > most[k]); say('L4', not miss, f'{f}, both sides kept: {len(have)} numbers, missing: {miss[:9] or "none"}; to tidy by hand, there twice: {twice[:12] or "none"}')
    hand = set()
    for i, a in enumerate(L):
        for b in L[i + 1:]: hand |= {x for x in git('merge-tree', '--write-tree', '--name-only', '--no-messages', a, b, ok=False).splitlines()[1:] if x}
    hand = sorted(hand); auto = [p for p in pair if p not in hand]
    say('L5', True, f'{len(auto)} files git joins by itself; make again after the merge: ' + ', '.join(p for p in hand if p in MADE) + '; needs a look: ' + (', '.join(p for p in hand if p not in MADE) or 'none'))
    rec = lambda c: {str(x.get('addr') or x.get('address')): x for x in json.loads(show(c, 'disassembly/maps/decoded_labels.json'))['records']}; J = {r: rec(r) for r in L}; two = set()
    for i, a in enumerate(L):
        for b in L[i + 1:]: m = rec(git('merge-base', a, b).strip()); two |= {k for k in J[a].keys() & J[b].keys() if J[a][k].get('name') != J[b][k].get('name') and m.get(k, {}).get('name') not in (J[a][k].get('name'), J[b][k].get('name'))}
    say('L6', len(two) < 50, f'{len(two)} addresses named in two lines: ' + (', '.join(sorted(two)) or 'none')); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); return not all(OK)


if __name__ == '__main__': sys.exit(main(sys.argv[1:] or newest()))
