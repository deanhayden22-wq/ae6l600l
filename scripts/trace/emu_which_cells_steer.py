#!/usr/bin/env python3
"""Row 441: the RAM cells whose name (items 444 and 445) only says who writes them: does any of them steer the engine?
The whole program of 20.19e runs warm at two points.  In a copy of the running machine one cell is held at another value than it has for 0.4 s, and timing, fuel, throttle, boost and cam are compared with the copy that was left alone (change_and_compare.py).
A cell that changes nothing here can still matter elsewhere (start, faults, other speeds).  Nothing in rom/ is changed."""
import json,os,re,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D
ROOT=os.path.join(H,'..','..')
def cells(clusters=('cells_sensor_messages','cells_throttle_boost_cams','which_cells_steer'),low=0x4000):
    o={}
    for r in json.load(open(ROOT+'/disassembly/maps/decoded_labels.json'))['records']:
        m=re.match(r'(u8|s8|u16|s16|32 bit|f32|u32|float)\b',r['comment']); a=int(r['address'],16)&0xFFFF
        if r['kind']=='ram' and (r.get('item') or 0) in(444,445,446,447,448,449,635) and m and r.get('cluster') in clusters and a>=low: o[a]=({'u8':1,'s8':1,'u16':2,'s16':2}.get(m.group(1),4),r['name'],r['comment'])
    return o
def table(C,hit,T):
    new=[a for a in hit if '[%04X]'%a not in T and '%04X'%a not in T]; print(len(hit),'cells change an output;',len(new),'of them are in no item of corrections.md')
    for a in sorted(hit): print('  %s[%04X] %s | %s | %s'%('NEW ' if a in new else '    ',a,C[a][1],' ; '.join(w+': '+', '.join('%s %+g'%x for x in d.items()) for w,d in hit[a].items()),C[a][2][:110]))
if __name__=='__main__':
    import emu_knock_whole_program as K
    C=cells(); print(len(C),'cells tried'); hit={}
    for w,rpm,l in(('2800/1.0',2800,1.),('4400/2.4',4400,2.4)):
        c=K.Knock('20.19e',rpm,l); c.hold(0x6354,4,0x42B40000); c.drive(6000)
        for a,d in D.compare(c,{a:D.hold_other(a,C[a][0]) for a in C}).items(): hit.setdefault(a,{})[w]=d
    table(C,hit,open(ROOT+'/docs/corrections.md').read())
