#!/usr/bin/env python3
"""Row 431: which tune file is in the car?  A scan tool shows the calibration check number (service 9, item 381); this lists that number for every file in rom/ and for both files named 20.19g.
  which_rom_by_check_number.py            the list, and how the two 20.19g files differ
  which_rom_by_check_number.py 0x1234     files with that first number
  which_rom_by_check_number.py FILE.bin   the number of that file and the files that are the same byte for byte"""
import glob,hashlib,os,subprocess,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import defs,emu_editor_limits as M,files_19g,emu_calibration_check_number as E
files_19g.put(M.ROMS); R=os.path.join(H,'..','..','rom')
def every():
    o={os.path.basename(f)[:-4]:open(f,'rb').read() for f in sorted(glob.glob(R+'/*.bin'))}
    o={k:v for k,v in o.items() if len(v)==1<<20 and '20.19g' not in k}; o['20.19g, first file (commit a78722c)']=M.ROMS['20.19g first']; o['20.19g, rebuilt (commit a21d01e)']=M.ROMS['20.19g']
    for n,c in (('third file','d22d4a1'),('fourth file, newest on 2027-01-02','fb8cf11')): o[f'20.19g, {n} (commit {c})']=subprocess.run(['git','show',c+':rom/AE5L600L 20g rev 20.19g.bin'],cwd=H,capture_output=True,check=True).stdout
    return o
if __name__=='__main__':
    A=every(); N={k:E.cvn(v) for k,v in A.items()}; a=sys.argv[1] if len(sys.argv)>1 else ''
    if os.path.exists(a):
        b=open(a,'rb').read(); print('number %04X %04X'%E.cvn(b),'| same file:',[k for k in A if A[k]==b] or 'none known'); sys.exit()
    if a: print([k for k in N if N[k][0]==int(a,16)] or 'no known file'); sys.exit()
    for k in N: print('%04X %04X  %s'%(*N[k],k))
    d={}
    for k in N: d.setdefault(N[k],[]).append(k)
    print('files that share a number:',[v for v in d.values() if len(v)>1 and len({hashlib.sha256(A[k]).digest() for k in v})>1] or 'none that differ')
    x,y=M.ROMS['20.19g first'],M.ROMS['20.19g']; D=[i for i in range(len(x)) if x[i]!=y[i]]; print(len(D),'bytes differ between the two 20.19g files')
    for t in defs.load().tables:
        if not t.address or 'Target Throttle Plate Position' not in t.name: continue
        p,q=t.read(x),t.read(y)
        if p==q: continue
        X=[float(v) for v in t.x_axis.read(x)]; Y=[float(v) for v in t.y_axis.read(x)]
        L=sorted(((float(q[j][i])-float(p[j][i]),float(p[j][i]),float(q[j][i]),X[i],Y[j]) for j in range(len(p)) for i in range(len(p[0])) if p[j][i]!=q[j][i]),key=lambda z:-abs(z[0]))
        print('%s 0x%X: %d cells differ; largest (first > rebuilt, at column, row):'%(t.name,t.address,len(L)),['%.1f > %.1f at %g, %g'%z[1:] for z in L[:6]])
    for g in((0x1,'20.19f'),):
        print('numbers that tell f, first g and rebuilt g apart:',len({E.cvn(M.ROMS[n])[0] for n in('20.19f','20.19g first','20.19g')})==3)
