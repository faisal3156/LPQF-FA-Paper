#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'!KU\( mac\(',g): return 0
    if '∥' in g or 'last(' in g: return 1
    if re.search(r'!Used|!Suspect|!FogSK',g): return 1
    if re.search(r'!KU\( ~',g): return 2
    if re.search(r'FogRec',g): return 5
    if '!KU(' in g: return 6
    if re.search(r'DevSt|DevWait|!DevKey',g): return 8
    return 4
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
