#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'(DevWait|DevWaitF|DevSt)\(',g): return 0
    if re.search(r'Cons\(|DevReq\(|DevDone\(|Step\(',g): return 1
    if re.search(r'Known\(|Corrupt\(',g) and '∥' in g: return 6
    if '∥' in g: return 3
    if '!KU(' in g: return 7
    return 4
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
