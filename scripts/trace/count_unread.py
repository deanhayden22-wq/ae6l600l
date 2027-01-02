#!/usr/bin/env python3
"""Row 490: which functions does the census still count as less than 90 % analysed, and what are they?  Groups by address, from disassembly/maps/function_census.json.  The groups are the parts the repo leaves unread on purpose (docs/corrections.md items 371, 377, 455)."""
import json,os
R=os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..','disassembly','maps','function_census.json')
G=((0x1D7C,0x1E90,'start program: unscrambling of a loaded program (access protection)'),(0x3800,0x3C00,'kernel helpers: read and named, item 455'),(0x8990,0x9900,'anti-theft'),(0x11D64,0x11E40,'anti-theft'),(0x261B2,0x263B0,'anti-theft'),(0x4B288,0x4F200,'anti-theft'),(0x57A88,0x57FD0,'access request on the serial line'),(0x5CD7C,0x5CE10,'access request'),(0x99E64,0x99FE0,'access request (service 0x27) over CAN'))
if __name__=='__main__':
    F=json.load(open(R))['functions']; F=F if isinstance(F,list) else list(F.values()); n=lambda x:int(x,16) if isinstance(x,str) else x; U=[f for f in F if f['analysed_pct']<90]; T=sum(f['insns'] for f in F); seen=0
    for a,b,t in G:
        g=[f for f in U if a<=n(f['entry'])<b]; seen+=len(g); print('0x%06X to 0x%06X  %3d functions %5d instructions  %s'%(a,b,len(g),sum(f['insns'] for f in g),t))
    print('in no group:',[f['entry'] for f in U if not any(a<=n(f['entry'])<b for a,b,_ in G)] or 'none'); print('%d of %d functions, %d of %d instructions (%.1f %%)'%(len(U),len(F),sum(f['insns'] for f in U),T,100*sum(f['insns'] for f in U)/T))
