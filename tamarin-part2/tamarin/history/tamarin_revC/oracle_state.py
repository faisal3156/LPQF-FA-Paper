#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'FogRec|!FogSK',g): return 1
    if re.search(r'last\(|∥',g): return 0
    if '!KU(' in g: return 5
    return 3
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
