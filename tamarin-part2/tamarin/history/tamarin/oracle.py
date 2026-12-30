#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
ku=set(re.findall(r'!KU\( (~\w+(?:\.\d+)?) \)',"\n".join(goals)))
def rank(g):
    m=re.search(r'FogRec\( [^,]+, (~\w+(?:\.\d+)?), (~\w+(?:\.\d+)?) \)',g)
    if m and (m.group(1) in ku or m.group(2) in ku): return 0
    if re.search(r'!DevKey|!FogSK|!Pub|Fr\(',g): return 0
    if re.search(r'last\(',g): return 1
    if re.search(r"!KU\( senc",g) or re.search(r"!KU\( h\(<'k[fi]'",g): return 2
    if re.search(r'!KU\( ~\w+(\.\d+)? \)',g): return 5
    if '∥' in g: return 0
    if re.search(r'!KU\( (aenc|mac)',g): return 6
    if re.search(r'Known\(|FogRec|DevSt|DevWait',g): return 8
    if '!KU(' in g: return 7
    return 4
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
