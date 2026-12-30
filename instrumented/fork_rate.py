"""Instrumented re-run of the theft tests: records whether the alarm was raised in each attempt.
Usage (from the repository root):
    python instrumented/fork_rate.py protocol/lpqf_protocol_revE.py protocol/lpqf_tests_revE.py 200
Writes fork_rate.json to the current directory."""
import sys, json
PROTO, TESTS, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
g = {"__name__": "lpqf"}
exec(compile(open(PROTO).read(), "protocol", "exec"), g)
src = open(TESTS).read()
src = src[:src.index("\nrows = []\nfor name, fn in attacks:")]
exec(compile(src, "tests", "exec"), g)
FD = g["ForkDetected"]; cnt = [0]
orig = FD.__init__
def init(self, *a, **k): cnt[0] += 1; orig(self, *a, **k)
FD.__init__ = init
out = []
for name, fn in g["attacks"]:
    if not (name.startswith("Active PCS") or name.startswith("Post-compromise") or name.startswith("Thief") or name.startswith("Forced quarantine")): continue
    s = rep = 0
    for _ in range(N):
        cnt[0] = 0
        s += g["attempt"](fn); rep += cnt[0] > 0
    out.append(dict(test=name, attempts=N, accepted=s, alarm_raised=rep)); print(out[-1], flush=True)
json.dump(out, open("fork_rate.json", "w"), indent=1)
