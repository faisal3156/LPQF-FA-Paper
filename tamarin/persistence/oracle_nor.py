#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'CleanAt\( .*@',g) and '∥' not in g: return 0
    if re.search(r'FogRec.*▶. #a2\b',g): return 1
    if re.search(r'(Known|Rec)\( .*@',g) and '∥' not in g: return 2
    if '∥' in g: return 3
    if re.search(r'DevSS|FogSK|!KU|!Pub|In\(',g): return 95
    if re.search(r'FogRec|DevSt|DevWait|DevRetry',g): return 90
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
