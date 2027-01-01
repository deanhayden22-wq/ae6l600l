#!/usr/bin/env python3
"""Row 293, log side: cam reading on every cold start, and when each fuel learning cell (AFL) first left 0 after the two flashes with a log from the first start (20.19c 7-29, 20.19e 11-24).
Usage: after_flash_in_logs.py [logs folder].  Not a check: the raw logs are not in git."""
import csv,glob,os,sys
L=(sys.argv[1] if len(sys.argv)>1 else os.path.expanduser("~/personal/ae6l600l/logs")).rstrip("/")+"/"
def cam():
    seen=set()
    for f in sorted(glob.glob(L+'*20.19[ce]*/log0*.csv')):
        t0=None; R=[]
        for r in csv.DictReader(open(f,errors='replace')):
            try: v=[float(r[k]) for k in('time','RPM','ECT','avcs','MPH','Accelerator')]
            except Exception: continue
            if t0 is None: t0=v[0]
            v[0]-=t0
            if v[0]>1500: break
            R.append(v)
        if not R or R[0][2]>110: continue
        key=tuple(R[100][:4]); 
        if key in seen: continue
        seen.add(key)
        cold=[x[3] for x in R if x[2]<122 and x[1]>500 and x[5]<1]; first=next((x for x in R if x[1]>500 and x[0]>15 and x[2]>122 and x[1]<1100 and x[5]<1),None)
        z=next((i for i in range(1,len(R)) if R[i][3]==0 and R[i-1][3]>=2 and R[i-1][5]<1),None)
        print(f.split('logs/')[1][:34],'start F',R[0][2],'cold cam mean %.1f max %.1f'%(sum(cold)/max(1,len(cold)),max(cold,default=-1)),'| first <1100 rpm, over 50C:',first and [round(x,1) for x in first[:4]],'| cam ->0:',z and [round(x,1) for x in R[z][:4]],'min rpm before',z and round(min((x[1] for x in R[:z] if x[0]>20),default=0)))
def fuel():
    B=[(0,6),(6,23),(23,40),(40,999)]
    for grp in (['11-24 20.19e','11-28 20.19e'],['7-29 20.19c','8-2 20.19c']):
        tot=0; done={}; steady=[0]*4; km=0; hist=[]
        for g in grp:
            for f in sorted(glob.glob(L+g+'/log0*.csv')):
                p=None; last=[None]*4; hold=0; pb=None
                for r in csv.DictReader(open(f,errors='replace')):
                    try: t,maf,afl,cl,rpm,mph=[float(r[k]) for k in('time','MAF','AFL','CL/OL','RPM','MPH')]
                    except Exception: continue
                    if rpm<400: continue
                    d=min(.2,max(0,t-p)) if p else 0; p=t; tot+=d; km+=mph*1.609*d/3600
                    b=next(i for i,(lo,hi) in enumerate(B) if lo<=maf<hi)
                    if cl==8: steady[b]+=d
                    hold=hold+d if b==pb else 0; pb=b
                    if hold>1.5:
                        last[b]=afl
                        if afl and b not in done: done[b]=(round(tot/60,1),round(km,1),afl,f.split('/')[-1],round(steady[b]))
                hist.append((g[:5],f[-11:-4],round(tot/60),round(km),last))
        print(grp,'cell: first non-zero after (min engine on, km, value, file, s closed loop in cell)',done)
        for h in hist: print('   ',*h)
if __name__=="__main__": cam(); fuel()
