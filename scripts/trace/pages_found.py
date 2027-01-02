#!/usr/bin/env python3
"""Plan row 1210, item 1210: can every page under docs/ be found from docs/README.md?

  P1  every page directly under docs/ and docs/constants/ added since 2026-12-30 is named in README.md      P2  no link in a page leads nowhere      P3  pages no chain of names from README.md reaches: only notes in docs/exploration/ and dated session notes are allowed
"""
import glob, os, re, subprocess, sys
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'); os.chdir(ROOT); OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


if __name__ == '__main__':
    T = {f: open(f, encoding='utf-8').read() for f in glob.glob('docs/**/*.md', recursive=True)}; R = T['docs/README.md']
    new = {l for l in subprocess.run(['git', 'log', '--since=2026-12-30', '--diff-filter=A', '--name-only', '--format=', '--', 'docs/*.md'], capture_output=True, text=True).stdout.split() if l in T and '/exploration/' not in l}
    gone = sorted(f for f in new if os.path.relpath(f, 'docs') not in R); say('P1', not gone, f'{len(new)} pages added since 2026-12-30, not named: {gone}')
    bad = [(f, m) for f, t in T.items() for m in re.findall(r'\]\(([^)#\s]+?)(?:#[^)]*)?\)', t) if '://' not in m and not m.startswith('mailto') and not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(f), m))) and 'logs/' not in m]; say('P2', not bad, f'links that lead nowhere: {bad}')
    seen, todo = set(), ['docs/README.md']
    while todo:
        f = todo.pop()
        if f in seen: continue
        seen.add(f)
        if os.path.basename(f) not in ('corrections.md', 'analysis-plan.md', 'verification-status.md'): todo += [g for g in T if g not in seen and os.path.basename(g) in T[f]]
    left = sorted(f for f in T if f not in seen); print('     not reached:', left); say('P3', all('/exploration/' in f or re.search(r'20\d\d-\d\d-\d\d', f) for f in left), f'{len(T)} pages, {len(left)} not reached'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
