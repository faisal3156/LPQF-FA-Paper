import sys, re
exec(open(sys.argv[1]).read())
src = open(sys.argv[2]).read()   # notebook part 3 (tests) of the revision under test
_CLOCK = [0]
def now_ms(): return int(time.time() * 1000) + _CLOCK[0]
ta = TA(); A, B = Fog("A", ta), Fog("B", ta); A.join(B); B.join(A)
i = src.index("def a_replay_moved_on("); j = src.index("# (15) pseudonym linkability")
exec(src[i:j])
for name, f in [("in", a_replay_moved_on_in), ("out", a_replay_moved_on_out)]:
    n = 60; s = sum(1 for _ in range(n) if f())
    print(name, "successful attacks:", s, "/", n)
