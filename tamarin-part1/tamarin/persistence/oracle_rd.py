#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'(Retry|AccMac)\( .*@',g) and '∥' not in g: return 0
    if re.search(r'!KU\( mac\(sss',g): return 1
    if re.search(r'DevSS\( .*@',g): return 2
    if re.search(r'!Bound',g): return 3
    if re.search(r'!KU\( sss',g): return 3
    if re.search(r'!FogSK|!Pub',g): return 4
    if '∥' in g: return 6
    if re.search(r'!KU\( mac\(',g): return 20
    if re.search(r'FogRec|DevSt|DevWait|DevRetry',g): return 90
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
