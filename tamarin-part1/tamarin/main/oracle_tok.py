#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'(Prod|Cons|Ev|Reg|DevReq|DevDone|End)\( .*@',g) and '∥' not in g: return 0
    if re.search(r'(DevSt|DevWait)\(.*▶. #(p2|x)$',g.strip()): return 1
    if '∥' in g: return 2
    if re.search(r'(DevSt|DevWait)\(',g): return 6
    return 5
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
