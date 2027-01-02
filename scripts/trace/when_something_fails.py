#!/usr/bin/env python3
"""Row 538: checks docs/when-something-fails.md: every item it cites exists in docs/corrections.md, every code it names has a record in the ROM's code list, every RAM address it names is in the label file.   when_something_fails.py"""
import json,os,re,sys
H=os.path.dirname(os.path.abspath(__file__)); D=os.path.join(H,'..','..'); sys.path[:0]=[H,os.path.join(H,'..')]
import every_stored_code as C
t=open(os.path.join(D,'docs/when-something-fails.md')).read(); c=open(os.path.join(D,'docs/corrections.md')).read(); bad=0
items=set()
for l in t.splitlines():
    if l.startswith('|') and l.count('|')>3: items|={int(x) for x in re.findall(r'\b\d{2,4}\b',l.rstrip('| ').rsplit('|',1)[1])}
    for m in re.findall(r'items? ([\d, ]+(?:and \d+)?)',l): items|={int(x) for x in re.findall(r'\d+',m)}
miss=[i for i in sorted(items) if not re.search(r'^## %d\.'%i,c,re.M)]; print(len(items),'items cited, missing:',miss or 'none'); bad+=len(miss)
rom=C.M.ROMS['20.19e'] if hasattr(C.M,'ROMS') else C.M.W.M.ROMS['20.19e']; C.ON.update({k:rom[0x9A770+k] for k in range(C.N)}); R={C.name(r[0]):r[3] for r in C.records(rom).values()}
codes=sorted(set(re.findall(r'\b[PU]\d{4}\b',t))); m=[q for q in codes if q not in R]; print(len(codes),'codes named, not in the code list:',m or 'none','| switched off in 20.19e:',[q for q in codes if q in R and not R[q]] or 'none'); bad+=len(m)
L={int(q['address'],16)&0xffff for q in json.load(open(os.path.join(D,'disassembly/maps/decoded_labels.json')))['records'] if int(q['address'],16)>>16==0xffff}
a=sorted(set(re.findall(r'0xFFFF([0-9A-F]{4})',t))); m=[x for x in a if int(x,16) not in L]; print(len(a),'RAM cells named, without a label:',m or 'none'); print('PASS' if not bad else 'FAIL'); sys.exit(bool(bad))
