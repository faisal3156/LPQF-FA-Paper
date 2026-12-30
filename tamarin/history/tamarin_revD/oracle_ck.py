#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'Step\( .*@ #x\b',g): return 0
    if re.search(r'FogRec.*▶. #x\b',g): return 1
    if re.search(r'FullAcc\( .*@',g) and '∥' not in g: return 2
    if '∥' in g and 'Corrupt' in g: return 3
    if '∥' in g and 'last' not in g: return 4
    if re.search(r'!KU\( ~',g): return 5
    if re.search(r'(Known|Step|Rec)\( .*@',g): return 6
    if '∥' in g: return 20
    if re.search(r'DevSS',g): return 30
    if re.search(r'FogRec|DevSt|DevWait|DevRetry',g): return 90
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
