#!/usr/bin/env python3
"""Row 473: disassembly/maps/table_effects.json (rows 466 to 471) read the other way round: for every output and situation the tables that move it, strongest first.  Writes docs/which-table-for-which-effect.md.  Use: which_table_for_which_effect.py"""
import json,os,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_what_each_table_moves as P
OUT=os.path.join(H,'..','..','docs','which-table-for-which-effect.md')
WHAT=(('timing','Timing (degrees)'),('mixture factor','Mixture (factor on fuel, 0.01 = 1 %)'),('pulse us','Injector time without dead time (µs)'),('plate','Throttle plate (%)'),('torque request','Torque request'),('boost target mm','Boost target (mmHg, 51.7 = 1 psi)'),('duty','Wastegate duty (%)'),
 ('cam target','Intake cam target (degrees)'),('load','Load (g/rev)'),('tip-in pulse','Tip-in fuel (µs)'),('cranking pulse','Cranking fuel (µs)'),('FBKC','FBKC (degrees)'),('FLKC','FLKC (degrees)'),('IAM','IAM'),('AFC','AFC'),('AFL','AFL'),('closed loop target','Closed loop target'))
SENSOR=('Sensor Scal','Manifold Pressure Sensor'); FAR={'MAF Sensor Scaling'}
def main():
    R=json.load(open(P.DATA)); T=P.tables(); N={**P.HEAD,**P.MORE}; S=[s for s in (*P.ORDER,*P.MORE) if s in R]
    o=['# Which table for which effect','','Made by `scripts/trace/which_table_for_which_effect.py` from the measurements of `what-each-table-moves.md` (20.19e, every table up and down by a tenth of its largest value). Strongest first, at most eight.',
       'First number: the table raised. Second: lowered. `↑` or `↓`: only raising or only lowering does something.','Sensor curves and the airflow curve move almost everything and are left out: they are there to make the reading true, not to tune with.','Strength compares a tenth of each table\'s own largest value. It is not a rank of how good an edit is.','']
    for k,h in WHAT:
        rows=[]
        for s in S:
            L=[]
            for n,d in R[s]['moved'].items():
                if n not in T or n in FAR or any(w in (T[n].category or '') for w in SENSOR): continue
                u=d.get('+10%',{}).get(k); v=d.get('-10%',{}).get(k)
                if u is None and v is None: continue
                g=lambda x:('+' if x>0 else '−')+('%.3g' if abs(x)<100 else '%.0f')%abs(x)
                L.append((-max(abs(u or 0),abs(v or 0)),n,g(u)+' / '+g(v) if None not in(u,v) else '↑ '+g(u) if v is None else '↓ '+g(v)))
            if L: L.sort(); rows.append('| %s | %s |'%(N[s],'; '.join('%s (%s)'%(n,t) for _,n,t in L[:8])+(' …' if len(L)>8 else '')))
        if rows: o+=['## '+h,'','| Situation | Tables |','|---|---|',*rows,'']
    open(OUT,'w').write('\n'.join(o)); print(len(o),'lines')
if __name__=='__main__': main()
