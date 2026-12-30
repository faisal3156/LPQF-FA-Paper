#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'(FogAcc|Retry|SuspBy|DevDone|Proc)\( .*@',g) and '∥' not in g: return 0
    if '∥' in g and 'Retry(' in g: return 1
    if re.search(r"!Bound",g): return 0
    if re.search(r"FogRec",g): return 2
    if '∥' in g and 'Corrupt' in g: return 3
    if re.search(r'Step\( .*@',g) and '∥' not in g: return 4
    if '∥' in g: return 6
    if re.search(r'!KU\( ~',g): return 5
    return 7
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
