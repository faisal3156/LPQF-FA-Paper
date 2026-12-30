#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'(Corrupt|DevFullReq|DevReq|Reg|Heal|AlarmOnG)\( .*@',g) and '∥' not in g: return 0
    if '∥' in g: return 1
    if re.search(r'!KU\( ~',g): return 2
    if re.search(r'!KU\( mac\(',g): return 3
    if re.search(r'!DevKey',g): return 4
    if re.search(r'!KU\( (aenc|sss)',g): return 6
    if re.search(r'FogRec|!Bound',g): return 7
    if '!KU(' in g: return 8
    if re.search(r'DevSt|DevWait',g): return 9
    return 5
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
