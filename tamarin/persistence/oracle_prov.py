#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'!KU\( ~',g): return 0
    if re.search(r'!KU\( h\(',g): return 1
    if re.search(r'!KU\( senc\(',g): return 2
    if re.search(r'!Bound',g): return 2
    if re.search(r'!DevKey',g): return 3
    if re.search(r'Step\( .*@',g): return 4
    if '∥' in g: return 6
    if re.search(r'Known\( .*@',g): return 90
    if re.search(r'FogRec|DevSt|DevWait|DevRetry',g): return 95
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
