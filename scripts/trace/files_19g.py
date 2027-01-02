#!/usr/bin/env python3
"""The two files that were both called 20.19g, by commit, so a check says the same whatever rom/ holds.  '20.19g first' = pull request 72, '20.19g' = rebuilt 2027-01-01 (pull request 75, the one in rom/ on main)."""
import hashlib,os,subprocess
H=os.path.dirname(os.path.abspath(__file__)); WHERE={'20.19g first':('a78722c','3e6ba689c612a877'),'20.19g':('a21d01e','abdea71803c51d5e')}
def put(*roms):
    for n,(c,s) in WHERE.items():
        b=subprocess.run(['git','show',c+':rom/AE5L600L 20g rev 20.19g.bin'],cwd=H,capture_output=True,check=True).stdout; assert hashlib.sha256(b).hexdigest().startswith(s)
        for r in roms: r[n]=b
