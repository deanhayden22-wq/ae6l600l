#!/usr/bin/env python3
"""Every raw log0*.csv as one pandas table, each file once (by md5), cached for the day's work.  For scripts that go through all logs; the raw logs are not in the repo.
    import log_frames; d = log_frames.load()      columns as logged, plus file (day/name), rev and L (60 x MAF / RPM).
AE_LOGS names another log folder.  The cache sits beside the system's temporary files and is made again when a log is added or changed."""
import glob,hashlib,os,re,tempfile
from multiprocessing import Pool
ROOT=os.environ.get('AE_LOGS','/home/dean/personal/ae6l600l/logs')
def files(): return sorted(x for p in('*/log0*.csv','April/*/log0*.csv') for x in glob.glob(os.path.join(ROOT,p)) if '/_' not in x)
def one(f):
    import pandas as pd
    h=hashlib.md5(open(f,'rb').read()).hexdigest(); d=pd.read_csv(f,encoding_errors='replace',on_bad_lines='skip',low_memory=False); d.columns=[c.strip() for c in d.columns]
    for c in d.columns: d[c]=pd.to_numeric(d[c],errors='coerce').astype('float64' if c=='time' else 'float32')
    d['file']=os.path.relpath(f,ROOT); return h,d
def load():
    import pandas as pd
    F=files(); assert F,'no logs under '+ROOT
    key=hashlib.md5(repr([(f,os.stat(f).st_size,os.stat(f).st_mtime) for f in F]).encode()).hexdigest()[:12]; c=os.path.join(tempfile.gettempdir(),'ae_logs_%s.pkl'%key)
    if os.path.exists(c): return pd.read_pickle(c)
    seen=set(); out=[]
    with Pool(4) as p:
        for h,d in p.imap(one,F):
            if h not in seen: seen.add(h); out.append(d)
    a=pd.concat(out,ignore_index=True); day=a['file'].str.replace(r'/[^/]*$','',regex=True)
    a['rev']=day.str.extract(r'(20\.\d+[a-g]?)',expand=False).fillna(day.map(lambda s:'20.17a' if re.match(r'6-1[35]',s) else '')).astype('category')
    a['file']=a['file'].astype('category'); a['L']=60*a['MAF']/a['RPM'].where(a['RPM']>300); a.to_pickle(c); return a
if __name__=='__main__':
    d=load(); print(len(d),'rows,',d['file'].nunique(),'files'); print((d.groupby('rev',observed=True).size()/1500).round(0).to_string(),'\nminutes at 25 rows a second')
