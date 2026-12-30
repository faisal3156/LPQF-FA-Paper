#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'(RetryFirst|RetryHeal|CurUse|Heal|CleanAt|Retry|BindAt)\( .*@',g) and '∥' not in g: return 0
    if re.search(r'!Bound',g): return 1
    if re.search(r'FogRec.*▶. #c1\b',g): return 1
    if re.search(r'Rec\( .*@ #c1\b',g) and '∥' not in g: return 2
    if re.search(r'Rec\( .*@ #c1\.',g): return 60
    if '∥' in g: return 3
    if re.search(r'(Rec|Known|Step)\( .*@',g): return 50
    if re.search(r'!KU|DevSS|FogSK|!Pub',g): return 95
    if re.search(r'FogRec|DevSt|DevWait|DevRetry',g): return 90
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
