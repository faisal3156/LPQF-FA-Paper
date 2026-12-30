#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if '∥' in g and 'Corrupt' in g: return 0
    if '∥' in g: return 1
    if re.search(r'(SuspBy|DevDone)\( .*@',g): return 3
    if re.search(r'(DevReq|End|Expire|FogAcc)\( .*@',g): return 4
    if re.search(r'FogRec|DevSt|DevWait',g): return 99
    if '!KU(' in g: return 50
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
