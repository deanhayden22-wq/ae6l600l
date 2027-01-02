#!/usr/bin/env python3
"""Row 500, logs: did the speed ever drop to 0 while the car was moving?  A run of rows with MPH 0 between two rows over 15 mph less than 3 s apart.    false_zero_speed_in_logs.py"""
import csv,glob,os
H=os.path.dirname(os.path.abspath(__file__)); import sys; sys.path[:0]=[H,os.path.join(H,'..')]
import cells_used_in_logs as C
def main():
    F=[f for f in sorted(glob.glob(C.LOGS+'**/log0*.csv',recursive=True)) if '_stale' not in f]; n=hit=0; hours=0
    for f in F:
        with open(f if isinstance(f,str) else f[0],errors='replace') as h:
            rd=csv.reader(h); hd=next(rd,[])
            if 'time' not in hd or 'MPH' not in hd: continue
            i,j=hd.index('time'),hd.index('MPH'); last=None; zero=0; pt=None; n+=1
            for r in rd:
                try: t,v=float(r[i]),float(r[j])
                except (ValueError,IndexError): continue
                if pt is not None and 0<t-pt<.5: hours+=(t-pt)/3600
                pt=t
                if v>15:
                    if zero and last is not None and 0<t-last<3: hit+=1; print('false 0:',os.path.basename(str(f)),'at',round(t,1))
                    last=t; zero=0
                elif v==0: zero+=1
    print('%d logs, %.1f h with a speed; %d times 0 between two rows over 15 mph'%(n,hours,hit))
main()
