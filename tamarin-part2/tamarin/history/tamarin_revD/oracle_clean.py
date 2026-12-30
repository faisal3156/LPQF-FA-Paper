#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'FogRec.*▶. #i\b',g): return 0
    if re.search(r'(FullAcc|Rec|Known|DevSet|Corrupt)\( .*@',g) and '∥' not in g: return 1
    if re.search(r'!KU\( ~',g): return 2
    if re.search(r'!KU\( (sss|h\()',g): return 3
    if re.search(r'!DevKey',g): return 3
    if re.search(r'!Bound',g): return 4
    if '∥' in g: return 5
    if re.search(r'FogRec',g): return 50
    if re.search(r'DevSt|DevWait|DevRetry',g): return 60
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
