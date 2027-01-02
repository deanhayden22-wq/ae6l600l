#!/usr/bin/env python3
"""Row 439: whose is the old coolant in the first rows of a log (item 569)?  The ROM side: what the ECU's own answer is while [4144] is still zero.  The log side: is the whole first row the last row of the log before, engine speed and all?  Needs the raw logs."""
import csv,glob,os,re,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import emu_requested_torque as T,stale_first_rows_in_logs as Z
from multiprocessing import Pool
COL=('ECT','IAT','ATM(psi)','RPM','MPH','Timing','MAP','MAF(V)','Accelerator','Throttle','AFL','IAM')
def ends(f):
    with open(f,errors='replace') as h: L=[r for r in csv.DictReader(h)]
    num=lambda r:{k:float(r[k]) for k in COL if r.get(k) not in(None,'')}
    try: return num(L[0]),num(L[1]),num(L[-1])
    except Exception: return None
if __name__=='__main__':
    m=T.machine(T.REV_E); m.write(0xFFFF4144,4,0); a=m.call(0x5D204); a=a if isinstance(a,int) else m.R[0]; print('the ECU before its first reading: [4144] = 0, getter 0x05D204 answers %d, shown as %.0f C = %.0f F'%(a&255,(a&255)-40,((a&255)-40)*1.8+32))
    F=sorted(set(glob.glob('/home/dean/personal/ae6l600l/logs/**/log0*.csv',recursive=True)))
    with Pool(9) as p: R=[x for x in p.map(Z.rd,F,2) if x]
    J=[x[0] for x in R if x[3] is not None]; n=same=0; root='/home/dean/personal/ae6l600l/logs/'
    print('log | columns of its first row equal to the last row of the log before it | the values that differ')
    for f in J:
        d,b=os.path.split(root+f); i=int(re.search(r'log(\d+)',b).group(1)); g=d+'/log%04d.csv'%(i-1)
        if not os.path.exists(g): print('   %-40s no earlier log in the folder'%f[-40:]); continue
        x,y=ends(root+f),ends(g)
        if not x or not y: continue
        K=[k for k in COL if k in x[0] and k in y[2]]; e=[k for k in K if abs(x[0][k]-y[2][k])<1e-6]; n+=1; same+=len(e)>=.8*len(K); print('   %-40s %d of %d | %s'%(f[-40:],len(e),len(K),{k:(x[0][k],y[2][k]) for k in K if k not in e}))
    print('first row = last row of the log before, in at least 8 of 10 columns: %d of %d'%(same,n))
    ok=(a&255)==40; print('Y1','PASS' if ok else 'FAIL','an ECU without a reading answers 32 F, not a warm value'); print('ALL PASS 1' if ok else 'FAIL 1'); sys.exit(not ok)
