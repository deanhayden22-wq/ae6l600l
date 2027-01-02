#!/usr/bin/env python3
"""Batch 65: what does each table of ECUFlash move on the running engine, and how much?  Every table and number with a definition (trouble code switches left out) is raised and lowered by a tenth of its largest value, one at a time, in the whole running program of 20.19e, in eight situations:
pedal press, full pull with a turbo model, lift with fuel cut, cranking, start at 20 C, cruise, hot at high load, hot idle.  Eleven outputs are compared with an untouched copy (largest difference of the highest or lowest value).
emu_what_each_table_moves.py SITUATION OUT.json  runs one situation;  emu_what_each_table_moves.py page [DIR SITUATION,SITUATION...]  makes docs/what-each-table-moves.md (with DIR: first collects those files into disassembly/maps/table_effects.json).  Stored ROM sums are corrected.  Nothing in rom/ or definitions/ is changed."""
import glob,json,os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import change_and_compare as D,check_tune as CT,emu_undefined_levers_more as E,emu_tables_without_effect_again as A,emu_idle_whole_program as I
PAGE=os.path.join(H,'..','..','docs','what-each-table-moves.md')
ORDER=('press','pull','lift','crank','start','cruise','hot','idle'); HEAD={'press':'pedal press','pull':'full pull','lift':'lift and fuel cut','crank':'cranking','start':'start at 20 °C','cruise':'steady 3000 rpm, load 0.6, pedal well in','hot':'hot, high load','idle':'idle'}
def idle(): c=I.Idle('20.19e',900.); c.run(15000); return [('idle',c,lambda c,ms,each:c.run(ms,each),1500)]
RUN={'press':E.press,'pull':E.pull,'lift':E.lift,'crank':A.crank,'start':E.startn,'cruise':A.cruise,'hot':lambda:[x for x in E.heat() if 'hot' in x[0] and 'idle' not in x[0]],'idle':idle}
def tables(): return {t.name:t for t in CT.D.tables if t.address and t.scaling and t.scaling.storagetype in A.FM and 'Trouble' not in (t.category or '') and t.n_cells and t.byte_length}
def run(s):
    J={(n,k):f for n,t in tables().items() for k,f in A.edits(t).items() if k in('+10%','-10%')}; o={}; D.OUT=D.OUT+(('tip-in pulse',0x7C3C,1.),)+((('cranking pulse',0x72FC,10.),) if s in('crank','start') else ())
    for n,c,go,ms in RUN[s]():
        for (t,k),d in D.compare(c,J,ms,group=6,step=go).items(): o.setdefault(t,{})[k]=d
    return dict(tried=len(J),moved=o)
def word(d):
    """the two changes of one table in one situation, as short text"""
    o=[]; ks=[]
    for k in d.values(): ks+=[x for x in k if x not in ks]
    for x in ks:
        v=[d[k][x] for k in('+10%','-10%') if k in d and x in d[k]]
        o.append('stops' if x=='stopped' else '%s %s'%(x,' / '.join('%+.2f'%a if abs(a)<10 else '%+.0f'%a for a in v)))
    return ', '.join(o[:4])+(' …' if len(o)>4 else '')
MORE={'cruisemaps':'light cruise, tumble valves shut','cold':'driving, coolant 40 °C','coldstart':'start at 0 °C','mild':'start at 50 °C','gear1':'1st gear, high load','gear5':'5th gear, high load','revlimit':'at the rev limit','topspeed':'215 to 245 km/h','knock':'after knock','learning':'fuel learning, 40 s'}
DATA=os.path.join(H,'..','..','disassembly','maps','table_effects.json'); SMALL=DATA.replace('.json','_small.json'); RARE=DATA.replace('.json','_rare.json')
def page(R):
    """R = {situation: {'tried': n, 'moved': {table: {'+10%': {output: change}, '-10%': ...}}}}"""
    T=tables(); dead=CT.dead(); cat={}; S=[s for s in (*ORDER,*MORE) if s in R]; name={**HEAD,**MORE}
    for n,t in T.items(): cat.setdefault(t.category or 'Other',[]).append(n)
    still=[n for n in T if not any(n in R[s]['moved'] for s in S)]
    o=['# What each table moves, measured','','Made by `scripts/trace/emu_what_each_table_moves.py` and `emu_what_tables_move_more.py` on 20.19e; data in `disassembly/maps/table_effects.json`. Every table or number was raised and lowered by a tenth of its **largest** value, one at a time, and the running program compared with an untouched copy.',
       'First number: raised. Second: lowered. One number: only one direction does something. Each is the largest shift of the highest or lowest value in that situation.','Units: timing, cam, FBKC and FLKC in degrees; pulse in µs without dead time; plate and duty in %; boost target in mmHg (51.7 = 1 psi); load in g/rev; mixture factor, AFC and AFL as they multiply fuel (0.01 = 1 %).','',
       'Situations: '+', '.join(name[s] for s in S)+'.','',
       '* It shows the size of an effect, not whether an edit is a good idea.','* A tenth of the largest value can be a lot for the small cells of the same table.',
       '* **Base timing:** the ECU takes the smaller of the primary map and its "Reference" twin, so raising only one of them shows nothing. Edit both together (item 127).',
       '* **Dead time** ("Injector Latency_") is added after the pulse shown here, so it is in the list at the end although it works. The same goes for values of cylinders 2 to 4: the page watches cylinder 1.',
       '* **Boost tables:** the full pull uses a simple turbo model. Read the direction, not the last digit.',
       '* **Real light cruise and highway driving** are other points: there the Cruise maps act at 7 to 8 % pedal and the Non-Cruise maps at 18 %. List: `disassembly/analysis/tables_at_real_points_trace.txt` (item 679).','* "Moved nothing" means: not in these situations. Tables that can never act are in `tables-without-effect.md`.','','%d tables and numbers; %d moved something, %d did not.'%(len(T),len(T)-len(still),len(still)),'']
    for c in sorted(cat):
        m=[n for n in cat[c] if n not in still]
        if not m: continue
        o+=['## '+c,'','| Table | Moves |','|---|---|']
        for n in sorted(m): o.append('| %s (`0x%06X`) | %s |'%(n,T[n].address,'<br>'.join('**%s:** %s'%(name[s],word(R[s]['moved'][n])) for s in S if n in R[s]['moved'])))
        o.append('')
    small=json.load(open(SMALL)) if os.path.exists(SMALL) else {}
    if small:
        o+=['## Acts, but on something not watched above','','Found by comparing the whole memory of the running program, each table halved and raised by half (`scripts/trace/emu_tables_that_seem_idle.py`, item 668). Cells: where the change shows in the situation with the fewest changed cells.','','| Table | Changes | Situations |','|---|---|---|']
        o+=['| %s (`0x%06X`) | %s | %s |'%(n,T[n].address,small[n]['cells'],', '.join(name[s] for s in S if s in small[n]['in'])) for c in sorted(cat) for n in sorted(cat[c]) if n in small and n in still]+['']
        still=[n for n in still if n not in small]
    rare=json.load(open(RARE)) if os.path.exists(RARE) else {}
    if rare:
        o+=['## Acts only in a rare state, or when changed very far','','Changed to 0, halved, raised by half and times four; also with low IAM, a lost sensor, launch control, neutral, clutch lift, rolling to a stop, a load step at idle, hot coolant and hot air (`scripts/trace/emu_tables_rare_states.py`, item 675).','','| Table | Where and what |','|---|---|']
        o+=['| %s (`0x%06X`) | %s |'%(n,T[n].address,rare[n]) for c in sorted(cat) for n in sorted(cat[c]) if n in rare and n in still]+['']
        still=[n for n in still if n not in rare]
    o+=['## Changed nothing at all' if small else '## Moved nothing here','']+(['What each of them is for, and the condition it needs: `definition-names-checked.md`.',''] if small else [])+['| Group | Tables |','|---|---|']
    for c in sorted(cat):
        m=[n+(' (never acts)' if T[n].address in dead else '') for n in sorted(cat[c]) if n in still]
        if m: o.append('| %s | %s |'%(c,'; '.join(m)))
    return '\n'.join(o)+'\n'
if __name__=='__main__':
    if sys.argv[1]!='page': json.dump(run(sys.argv[1]),open(sys.argv[2],'w')); sys.exit(0)
    if len(sys.argv)>3: R={s:json.load(open(os.path.join(sys.argv[2],s+'.json'))) for s in sys.argv[3].split(',')}; json.dump(R,open(DATA,'w'),indent=0,sort_keys=True)
    p=page(json.load(open(DATA))); open(PAGE,'w').write(p); print('%d lines written'%p.count('\n'))
