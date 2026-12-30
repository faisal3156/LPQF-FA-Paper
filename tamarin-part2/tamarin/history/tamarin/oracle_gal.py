#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if '∥' in g and 'Known(' in g: return 9
    if '∥' in g and re.search(r'FogAcc|DevReq|End\(|Step\(',g): return 0
    if '∥' in g: return 1
    if re.search(r'(SuspBy|DevDone|DevReq|End)\( .*@',g) and '∥' not in g: return -1
    if re.search(r'Step\( .*@',g): return 8
    return 5
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
