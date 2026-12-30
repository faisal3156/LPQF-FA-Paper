#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'Step\( .*@',g) and '∥' not in g: return 7
    if re.search(r'AlarmOn|!Suspect|!Used',g) and '∥' not in g: return 0
    if '∥' in g and 'Known(' in g: return 8
    if '∥' in g and 'DevDone(' in g: return 1
    if '∥' in g and 'Step(' in g: return 1
    if '∥' in g and re.search(r'DevReq|Reg\(',g): return 2
    if '∥' in g: return 3
    return 6
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
