#!/usr/bin/env python3
import sys,re
goals=[l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:',l)]
stepk=set(re.findall(r"h\(<'k[fi]', [^,]+, (~\w+(?:\.\d+)?)","\n".join(goals)))
ku=set(re.findall(r'!KU\( (~\w+(?:\.\d+)?) \)',"\n".join(goals)))
def rank(g):
    m2=re.search(r'!KU\( (~\w+(?:\.\d+)?) \)',g)
    if m2 and m2.group(1) in stepk: return 0
    if '∥' in g or 'last(' in g: return 0
    if '!DevKey' in g and '▶₁' in g: return 8
    if re.search(r'!DevKey|!FogSK|!Pub|Fr\(',g): return 1
    m=re.search(r'FogRec\( [^,]+, (~\w+(?:\.\d+)?), (~\w+(?:\.\d+)?) \)',g)
    if m and (m.group(1) in ku or m.group(2) in ku): return 1
    if re.search(r"!KU\( senc|!KU\( h\(<'k[fi]'",g): return 2
    if re.search(r'@ #',g) and '!KU' not in g: return 3
    if re.search(r'!KU\( ~',g): return 8
    if re.search(r'FogRec',g): return 6
    if '!KU(' in g: return 7
    if re.search(r'DevSt|DevWait',g): return 9
    return 5
for l in sorted(goals,key=lambda l:(rank(l.split(':',1)[1]),int(l.split(':')[0]))): print(l.split(':')[0])
