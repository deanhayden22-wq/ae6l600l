#!/usr/bin/env python3
"""Row 456: writes docs/tables-worth-a-definition.md from ROM bytes: the few tables no definition names that do something in driving and that an owner may want to see, with data and axis addresses, type and scale.
Check: the program's own lookup routine (0x0BE830 one axis, 0x0BE8E4 two axes) is run at every axis point and must give every printed value.  --write writes the page.  Nothing in rom/ or definitions/ is changed."""
import os,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import desc_types as T,emu_editor_limits as M,fast_emu as Q
PAGE=os.path.join(H,'..','..','docs','tables-worth-a-definition.md'); ROM,ST=M.ROMS['20.19e'],M.ROMS['stock']; W=lambda a:struct.unpack_from('>I',ROM,a)[0]
# record, suggested name, unit of the values, axes, what it does, items
PICK=((0xAC760,'Small Pulse Factor','factor on the injector pulse','injector pulse before the factor, us','below 4000 rpm and 600 us the pulse is multiplied by this; the one table to look at when new injectors run rich or lean at very small pulses','414'),
 (0xAD810,'Cold Factor of the Transient Fuel','factor','coolant C; manifold pressure in mmHg absolute divided by 100, so 5, 7 and 10 are 500, 700 and 1000 mmHg','the extra fuel for rising pressure is multiplied by this while the engine is not yet warm, most of all in vacuum','649, 650'),
 (0xACCA8,'Transient Fuel by Pressure Change','addend, 0 = none','change of manifold pressure over two passes, mmHg divided by 100','extra or less fuel when manifold pressure rises or falls','644, 649'),
 (0xADEA8,'Tip-in Timing Pull','degrees','throttle step','how deep timing is pulled for a moment after a press; 20.19g halves it with the numbers 0x0D2C9C and 0x0D2CA4 instead','224, 629, 644'),
 (0xAF764,'Cam Target Factor by Coolant','factor','coolant C','the intake cam target is multiplied by this','127, 636'),
 (0xAAF5C,'Cold Start Retard, Air Needed','grams of air since the start','coolant at the start, C','the retard of a cold start ends after this much air','464'))
def rows(a):
    t=T.read_table(ROM,a); two=t['dim']=='2D'; return t,two
def check(a):
    t,two=rows(a); e=Q.Fast(ROM); ax=t['axes']; worst=0.; n=0
    if two:
        for i,y in enumerate(ax['x']):
            for j,x in enumerate(ax['y']):
                e.call(0xBE8E4,regs={4:a},fregs={4:x,5:y}); worst=max(worst,abs(struct.unpack('>f',struct.pack('>I',e.c.FR[0]))[0]-t['values'][i][j])); n+=1
    else:
        for x,v in zip(ax['x'],t['values']):
            e.call(0xBE830,regs={4:a},fregs={4:x}); worst=max(worst,abs(struct.unpack('>f',struct.pack('>I',e.c.FR[0]))[0]-v)); n+=1
    return n,worst
def page():
    o=['# Tables worth a definition','','Six tables no definition names, out of 823 tried (corrections items 636, 644 to 651). They do something in driving and have a use. Made from ROM bytes by',
       '`scripts/trace/emu_tables_worth_a_definition.py --write`; every value was checked with the program\'s own lookup. None was tried on the car. This is a list, not advice to edit.','',
       'Value shown = stored number × scale + offset. Type and order are big-endian, as in the other tables.','']
    f=lambda v:'%.4g'%v
    for a,name,unit,axis,what,items in PICK:
        t,two=rows(a); d=W(a+(12 if two else 8)); ax=t['axes']; same=T.read_table(ST,a)['values']==t['values']
        o+=['## %s'%name,'','%s. Items %s. %s.'%(what[0].upper()+what[1:],items,'Same in stock and tune' if same else 'Changed in the tune'),'','| | |','|---|---|','| Record | `0x%06X` |'%a,'| Data | `0x%06X`, %s, %s |'%(d,t['type_name'],'%d rows of %d'%(len(ax['x']),len(ax['y'])) if two else '%d values'%len(ax['x'])),
            '| Scale, offset | %s, %s |'%(t['scale'],t['bias']) if t['scale'] is not None else '| Scale | none, stored as shown |','| Unit | %s |'%unit,'| Axis | `0x%06X`%s float32: %s |'%(W(a+4),' and `0x%06X`,'%W(a+8) if two else ',',axis),'']
        if two: o+=['| | '+' | '.join(f(x) for x in ax['y'])+' |','|---'*(len(ax['y'])+1)+'|']+['| **%s** | '%f(y)+' | '.join(f(v) for v in r)+' |' for y,r in zip(ax['x'],t['values'])]
        else: o+=['| '+' | '.join(f(x) for x in ax['x'])+' |','|---'*len(ax['x'])+'|','| '+' | '.join(f(v) for v in t['values'])+' |']
        o.append('')
    o+=['## Left out on purpose','','* The 18 tables of the torque self-test (item 644): a change gives P0606.','* `0x0ACB54` and `0x0ACB68`: already in ECUFlash as rows 2 and 3 of "Tau Input A Rising Load Activation" (item 433).',
        '* Pedal scale `0x0AB134`, idle air and idle timing tables: they work, and an error there shows at every stop.','* `0x0AD440`, which cylinders are cut: bit patterns, not numbers.','']
    return '\n'.join(o)
if __name__=='__main__':
    ok=True
    for a,name,*_ in PICK: n,w=check(a); ok&=w<2e-3; print('  0x%06X %-42s %3d points, largest difference %.5f'%(a,name,n,w))
    print('T1','PASS' if ok else 'FAIL','the program reads every printed value')
    p=page()
    if '--write' in sys.argv: open(PAGE,'w').write(p)
    g=os.path.exists(PAGE) and open(PAGE).read()==p; print('T2','PASS' if g else 'FAIL','the page on disk is the one made from the bytes'); print('ALL PASS 2' if ok and g else 'FAIL'); sys.exit(not(ok and g))
