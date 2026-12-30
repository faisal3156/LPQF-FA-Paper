#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'RecF\( .*@ #i\b',g): return 0
    if re.search(r"FogRec.*▶. #(i|a2)\b",g): return 1
    if re.search(r'CleanAt\( .*@',g) and '∥' not in g: return 2
    if 'last(' in g: return 70
    if '∥' in g and ('#a2' in g or 'Corrupt' in g): return 3
    if re.search(r'(Rec|Known|RecF|AdvAcc|FogAcc)\( .*@',g) and '∥' not in g: return 4
    if '∥' in g: return 5
    if re.search(r'DevSS|FogSK|!KU|!Pub',g): return 95
    if re.search(r'FogRec|DevSt|DevWait|DevRetry',g): return 90
    return 10
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
