#!/usr/bin/env python3
"""Rows 521 and 522, logs: every time rpm passed 6600 in the raw logs (not in the repo): highest rpm, boost there, and how long until rpm was back under 6400.  Also gear changes with the pedal over 60 % all the way.   rev_cut_in_logs.py"""
import csv,glob,os
L='/home/dean/personal/ae6l600l/logs/'; K=('time','RPM','MAP','ATM(psi)','Accelerator','MPH','IPW'); n=0; flat=0
for f in sorted(glob.glob(L+'**/log0*.csv',recursive=True)):
    if '_stale' in f: continue
    R=[]
    for q in csv.DictReader(open(f,errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    i=0
    while i<len(R):
        if R[i][1]>=6600:
            j=i
            while j<len(R) and R[j][1]>=6400: j+=1
            x=max(R[i:j],key=lambda r:r[1]); n+=1; print('%-44s %6.1f s: highest %d rpm, boost %.1f psi, pedal %d %%, %d mph, over 6400 for %.2f s, shortest pulse %.2f'%(f[len(L):][:44],x[0],x[1],x[2]-x[3],x[4],x[5],R[j-1][0]-R[i][0],min(r[6] for r in R[i:j]))); i=j
        i+=1
    for i in range(12,len(R)):
        w=R[i-12:i+1]
        if w[-1][0]-w[0][0]<.8 and w[0][1]-w[-1][1]>700 and min(r[4] for r in w)>60 and w[-1][5]>15 and abs(w[0][5]-w[-1][5])<4: flat+=1
print('%d times over 6600 rpm; %d rows of a drop of 700 rpm with the pedal over 60 %% all the way'%(n,flat))
