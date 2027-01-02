#!/usr/bin/env python3
"""Row 1725: which open points of items 900 to 1721 can the ROM code still answer?
Collects every sentence of docs/corrections.md and every LIMITS / NOT ... section of the traces of these items that says something is open, and holds them against the table below, which was filled in by reading them.
  O1 every item with such a sentence is in the table     O2 no item in the table without one     then the counts and the list of what is left for the code
open_points_900.py [--all]"""
import collections, os, re, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
WORD = re.compile(r'(not established|not covered|not (?:yet )?run\b|not traced|not checked|not tested|not tried|not searched|not decoded|left open|still open|open point|unknown|not settled|not known|only a log|needs a log|not read\b|not measured|not proven|not compared|not looked)', re.I)
HEAD = re.compile(r'^\W*(NOT (?:ESTABLISHED|COVERED|RUN|SETTLED|CHECKED|TESTED|MEASURED|READ|DONE|PROVEN|LOOKED|TRIED)|OPEN\b|STILL OPEN|LIMITS?\b|WHAT (?:IS )?(?:LEFT|STAYS|ONLY|A LOG)|LEFT\b|ONLY A LOG|NEEDS A LOG|UNKNOWN)', re.I)
# C = the code can still answer it   L = only a log or the car   D = answered since, or a plan row has it   N = nothing to find out: a limit of the method, a small sample, outside the program, or no open point after all
T = """
902 L which injector on the engine is channel 0 | 904 D flag bytes: items 1118, 1126 | 905 N pairs of bytes: too many to try | 906 D [7AF4] is a fuel addend that is never on: items 108, 863 | 907 D fault bytes at idle and in a start: 1118, 1126
908 D the 426 rows: item 949 | 914 D tumble valves: item 924; log 0xFFFF6458, 0xFFFF645C | 915 L 0xFFFF805C, bytes 0xFFFF64F5, 0xFFFF8075 | 918 L 0xFFFF7C3C, byte 0xFFFF7C5C | 920 D the odd starts: item 926 | 921 L a full pedal pull
923 N other tables do not decide which tune it is | 924 L 0xFFFF6458, 0xFFFF645C, byte 0xFFFF647C | 925 L start under 27 F | 926 L 0xFFFF8000, byte 0xFFFF5BE3 | 928 L 0xFFFF77D8, 0xFFFF43FC | 930 L 0xFFFF345C, 0xFFFF8A14
932 L 0xFFFF43FC, byte 0xFFFFA4DD, u16 0xFFFF7824 | 933 L 0xFFFF345C, u16 0xFFFF346C, byte 0xFFFF3470 | 936 N no open point | 938 L byte 0xFFFF5BE3 | 940 N no open point | 943 L few rows over 90 % duty | 948 L full-pedal half of the pulse tables
950 L few seconds at high load | 952 D item 956 | 956 L more winter days | 966 N no open point | 967 L first 0.35 s after a gear change | 970 L mixture of the first half minute | 975 L first log of 20.19g | 980 L first log of 20.19g | 983 N no fixed point at the rich end
985 N which starts were a flash | 990 N small sample | 995 N small sample | 997 L 20.19e in heat | 998 N pairs cannot part pedal and plate | 1102 N labels outside the function list | 1104 N the reader was not fresh | 1105 N random states are no proof
1106 D chip registers: items 1722 and 365; single byte write: chip manual | 1107 D lamp for P050A / P050E at the second failing start in a row: list of item 349 | 1108 C whole-program peak boost for the newest 20.19g | 1109 D throttle self-tests: item 1116 | 1110 L rear sensor after a cut | 1111 L which relay each fan step drives
1112 N method | 1113 N method | 1114 L the list of item 594 | 1115 N method | 1116 L how fast the real plate moves | 1117 N method | 1118 D starts and slow effects: items 1125, 1126 | 1120 L knock and learning in a real drive | 1121 D sensors a little wrong: row 1721
1122 N method | 1123 D the joining was done | 1125 C two-byte counters that need over 0.4 s or act only in a start | 1126 D other temperatures: row 1722 | 1127 N method | 1128 C key off and on while rolling | 1129 N method | 1130 L does the supply hold for the 3.6 s after key-off
1131 D row 933 | 1132 N serial memory and switched-off cuts | 1133 D second and third tip-in timing pull: item 1709 (branch repeated-tip-in-pull-2027-01-02) | 1134 C four fault-test points that were only read | 1135 D row 1723 | 1136 N access lock | 1137 D item 1142 | 1138 N method | 1140 N no open point
1142 N no open point | 1145 D item 1159 | 1146 C 15 quoted limits whose compare was never reached | 1150 N access lock | 1152 N no open point | 1154 D who sets [24F6]: item 809, the P1449 test | 1159 C [A188] as one bit per cylinder | 1161 N no open point | 1163 D the joining was done
1205 L real knock or noise after a press | 1218 C is lasting knock taken for normal by the knock level | 1222 L first log with the new channels | 1223 D item 1249 | 1224 N small sample | 1229 L real injected fuel | 1232 L first log of 20.19g | 1237 N method | 1239 L would it cut knock
1240 D items 1249, 1256 | 1244 L neutral and clutch bytes 0xFFFF65C0, 0xFFFF65D0 | 1245 N small sample | 1246 N method | 1248 N no open point | 1249 N method | 1250 D item 1253 | 1252 L air conditioning | 1253 N method | 1264 N method | 1268 L air past the sensor at idle
1269 L second fan step with the air conditioning on | 1276 L first log with the new channels | 1286 L heater | 1292 N method | 1600 D item 1729 | 1601 C six gates not run to their flag | 1702 L see its list | 1706 C front sensor test in the whole program | 1707 L real dirt
"""
TAB = {}
for e in re.split(r'[|\n]', T):
    m = re.match(r'\s*(\d+) ([CLDN]) (.+?)\s*$', e)
    if m: TAB[int(m[1])] = (m[2], m[3])


def sentences():
    o = collections.defaultdict(list); tr = {}
    for p in re.split(r'(?m)^(?=## \d+[. ])', open(os.path.join(R, 'docs/corrections.md'), encoding='utf-8').read())[1:]:
        k = int(re.match(r'## (\d+)', p)[1])
        if not 900 <= k <= 1721: continue
        o[k] += [l.strip() for l in p.split('\n')[1:] if WORD.search(l)]
        for t in re.findall(r'disassembly/analysis/([\w.]+\.txt)', p)[:1]: tr.setdefault(t, k)
    for t, k in tr.items():
        f = os.path.join(R, 'disassembly/analysis', t); L = open(f, encoding='utf-8', errors='replace').read().split('\n') if os.path.exists(f) else []; i = 0
        while i < len(L):
            if not HEAD.match(L[i]) or '|' in L[i][:20]: i += 1; continue
            j = i + 1
            while j < len(L) and j < i + 12 and L[j].strip() and not re.match(r'^[A-Z][A-Z ]{5,}', L[j]): j += 1
            o[k].append(t[:-4] + ': ' + ' '.join(x.strip() for x in L[i:j] if x[:3] != '===')); i = j
    return {k: v for k, v in o.items() if v}


def main():
    O = sentences(); ok = []
    def say(n, c, t): ok.append(c); print(n, 'PASS' if c else 'FAIL', t)
    a = sorted(set(O) - set(TAB)); b = sorted(set(TAB) - set(O))
    say('O1', not a, f'{len(O)} items hold {sum(map(len, O.values()))} such sentences; not in the table: {a or "none"}'); say('O2', not b, f'in the table without such a sentence: {b or "none"}')
    N = {'C': 'the code can still answer', 'L': 'only a log or the car', 'D': 'answered since, or a plan row has it', 'N': 'nothing to find out'}
    for c in 'CLDN': print(f'  {N[c]}: {sum(v[0] == c for v in TAB.values())}')
    for c in 'CLDN' if '--all' in sys.argv else 'C':
        print(N[c] + ':')
        for k, v in sorted(TAB.items()):
            if v[0] == c: print(f'   {k}  {v[1]}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); return not all(ok)


if __name__ == '__main__': sys.exit(main())
