#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'CurUse\( .*@',g): return 0
    if re.search(r'FogRec.*▶. #[ij]\b',g): return 1
    if re.search(r'Step\( .*@',g): return 2
    if re.search(r'FogRec.*▶. #vr\b',g): return 3
    if '∥' in g: return 4
    return 6
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
