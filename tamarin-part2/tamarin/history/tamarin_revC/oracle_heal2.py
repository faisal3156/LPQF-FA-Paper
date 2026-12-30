#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
def rank(g):
    if re.search(r'(FullAcc|DevSS)\( .*@',g) and '∥' not in g: return -1
    if '!DevKey' in g and '▶₁' in g: return 9
    if re.search(r'!KU\( sss\(',g): return -2
    if re.search(r'!KU\( ~',g): return 0
    if re.search(r"!KU\( senc|!KU\( h\(<'k[fi]'",g): return 1
    if re.search(r'!DevKey|!FogSK|!Pub|Fr\(',g): return 2
    if '∥' in g: return 3
    if re.search(r'DevSt|DevWait|FogRec',g): return 8
    if '!KU(' in g: return 6
    return 4
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
