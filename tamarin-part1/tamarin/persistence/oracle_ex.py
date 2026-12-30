#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'Register|Fog_init|!FogSK|!Pub|Fr\(',g): return 0
    if re.search(r'(DevDone|Alarm|AlarmOn)\( .*@',g): return 0
    if re.search(r'(DevWait|DevWaitF|DevSt|FogRec)\(',g): return 1
    if re.search(r'!DevKey|!Used|!Suspect',g): return 1
    if '!KU(' in g: return 3
    return 2
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
