#!/usr/bin/env python3
"""Row 440: bytes without a definition that differ between tune files in rom/ (each against the one before, and against stock), and what the project knows about them (docs/allocation.json, check_tune.NAMED, scaling sheet)."""
import glob,json,os,re,struct,sys
H=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[H,os.path.join(H,'..')]
import check_tune as C,emu_editor_limits as M,files_19g
files_19g.put(M.ROMS); ROOT=os.path.join(H,'..','..'); A=json.load(open(ROOT+'/docs/allocation.json'))['rom']
def key(n): m=re.search(r'20\.(\d+)([a-g]?)',n); return (int(m.group(1)),m.group(2)) if m else (0,'')
if __name__=='__main__':
    R={re.search(r'20\.\d+[a-g]?',os.path.basename(f)).group(0) if '20.' in os.path.basename(f) else 'stock':open(f,'rb').read() for f in glob.glob(ROOT+'/rom/*.bin')}; R={k:v for k,v in R.items() if len(v)==1<<20 and k!='20.19g'}; R=dict(sorted(R.items(),key=lambda x:key(x[0]))); R['20.19g first']=M.ROMS['20.19g first']; R['20.19g']=M.ROMS['20.19g']
    O=list(R); own=lambda a:next((x['id'] for x in A if int(x['start'],16)<=a<=int(x['end'],16)),None) or next((v for k,v in C.NAMED.items() if k<=a<k+4),None); seen={}
    for p,n in zip(O,O[1:]):
        for a,b in C.changed(R[n],R[p])[1]: seen.setdefault((a,b),[]).append(n)
    print('bytes | first changed in (each file against the one before) | known as | value stock > 20.19e > 20.19g')
    bad=[]
    for (a,b),n in sorted(seen.items()):
        q=a&~3; g=lambda k:R[k][a:b+1].hex() if b-a<8 else '%d bytes'%(b-a+1); w=own(a) or '?'; bad+=[(hex(a),n)] if w=='?' else []; print('   0x%05X..%05X | %s | %s | %s > %s > %s'%(a,b,', '.join(n),w,g('stock'),g('20.19e'),g('20.19g')))
    print('without a known meaning:',bad or 'none')
