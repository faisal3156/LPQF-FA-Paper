#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'FogAcc\( .*@',g) and '∥' not in g: return 0
    if re.search(r'!Bound',g): return 1
    if re.search(r'!KU\( (sss|~)',g): return 2
    if re.search(r'!KU\( mac\(',g): return 2
    if re.search(r'FogRec.*▶. #a[0-9.]*\b',g): return 3
    if '∥' in g and 'Corrupt' in g: return 4
    if '∥' in g: return 5
    if re.search(r'FogRec',g): return 60
    if re.search(r'DevSt|DevWait',g): return 90
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
