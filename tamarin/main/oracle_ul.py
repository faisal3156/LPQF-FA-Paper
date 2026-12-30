#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if '∥' in g and re.search(r'DevReq|DevDone|Step\(',g): return 0
    if '∥' in g: return 2
    if re.search(r'Step\( .*@',g) and '∥' not in g: return -1
    return 5
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
