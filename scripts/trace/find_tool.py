#!/usr/bin/env python3
"""Row 496: find the script that already answers a question.  Searches the first lines of every script in scripts/, scripts/trace and scripts/analysis.
    python3 scripts/trace/find_tool.py boost spool          scripts whose description holds all the words
    python3 scripts/trace/find_tool.py --used               which modules the other scripts build on, most used first"""
import ast,collections,glob,os,re,sys
ROOT=os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),'..'))
def doc(p):
    try: return (ast.get_docstring(ast.parse(open(p,encoding='utf-8',errors='replace').read())) or '').strip()
    except SyntaxError: return ''
def scripts(): return sorted(p for d in('','trace','analysis','mapping','tunelib') for p in glob.glob(os.path.join(ROOT,d,'*.py')))
if __name__=='__main__':
    a=sys.argv[1:]; P=scripts(); n=lambda p:os.path.relpath(p,os.path.dirname(ROOT))
    if a==['--used']:
        M={os.path.basename(p)[:-3]:p for p in P}; c=collections.Counter()
        for p in P:
            t=open(p,encoding='utf-8',errors='replace').read(); c.update({w for l in re.findall(r'^\s*(?:import|from)\s+(.+)$',t,re.M) for w in re.findall(r'\w+',l) if w in M and M[w]!=p})
        for m,k in c.most_common(25): print('%4d  %-45s %s'%(k,n(M[m]),doc(M[m]).split('\n')[0][:130]))
        sys.exit()
    h=0; bare=0
    for p in P:
        d=doc(p); bare+=not d
        if a and all(w.lower() in (os.path.basename(p)+' '+d).lower() for w in a): h+=1; print('%-52s %s'%(n(p),' '.join(d.split('\n')[0].split())[:170]))
    print('%d of %d scripts match; %d have no description'%(h,len(P),bare))
