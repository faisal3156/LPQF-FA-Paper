"""Exhaustive bounded verification of fork detection on the real implementation (real ML-KEM-512, HMAC, HKDF).
Every sequence of actions of length <= DEPTH over {legitimate device: full, fast, full-with-lost-reply; adversary with a
stolen copy of K_D: full, fast} is executed from a fresh device state. Properties checked on every trace:
 P1 (no undetected persistence): after the legitimate device has a request processed by the fog that follows the adversary's
    last acceptance, the adversary is never accepted again.
 P2 (detection): if the adversary is accepted and the legitimate device later contacts the fog, the quarantine alarm is raised
    by the end of the trace whenever the adversary attempts again after that contact, or immediately if the legitimate request hits a used step.
 P4 (no silent lock-out): after an adversary acceptance, no request of the legitimate device is rejected without an alarm.
 P3 (no false alarms): traces without adversary actions never raise the alarm and the legitimate device is never locked out."""
import itertools, sys, time, json
exec(open(sys.argv[1]).read()); random.seed(1)                       # notebook parts 1-2 (real primitives and protocol code)
ta = TA(); A, B = Fog("A", ta), Fog("B", ta); A.join(B); B.join(A)
MUT = sys.argv[3] if len(sys.argv) > 3 else ""
if MUT == "nofork":                                   # mutant 1: fork detection disabled (no history, no identity proof)
    def fork_check(F, P, check_mac): raise ValueError("unknown pseudonym")
if MUT == "noproof":                                  # mutant 3: no identity proof (history-only detection)
    _orig_fc = fork_check
    def fork_check(F, P, check_mac):
        try: return _orig_fc(F, P, check_mac)
        except UnknownPseudonym: raise ValueError("unknown pseudonym")
if MUT == "nograce":                                  # mutant 2: fast path allowed on the re-used grace step
    _orig_fast = fog_fast
    def fog_fast(F, q):
        r_saved = {n: dict(v) for n, v in F.devices.items()}
        for v in F.devices.values(): v["_p"] = v.get("prev"); v["prev"] = None
        try: return _orig_fast(F, q)
        finally:
            for n, v in F.devices.items():
                if "_p" in v: v["prev"] = v.pop("_p") if v.get("prev") is None else v.get("prev")
DEPTH = int(sys.argv[2]); ACTS = ["Dfull", "Dfast", "DfullLost", "Xfull", "Xfast"]
class Clone:
    def __init__(s, D):   # CorruptDev copies the ratchet state; K_id stays in the secure element unless MUT == "extracted"
        s.K, s.t, s.home, s.dir, s.name = D.K, D.t, D.home, dict(D.dir), D.name   # the stolen state includes the device identifier
        s.Kid = D.Kid if MUT == "extracted" else os.urandom(32)
    def pid(s): return HMAC(s.K, b"pid", u64(s.t))[:16]
    def se_tag(s, cookie, pid_F, P): return idtag(s.Kid, cookie, pid_F, P)
def ask(party, fn, *a):
    """Send a request; on an identity-proof challenge the party answers with its secure-element tag."""
    try: return fn(A, *a)
    except UnknownPseudonym as e: respond_unknown(party, A, e)       # raises ForkDetected or ValueError
def cleanup(F, name):
    F.devices.pop(name, None)
    for idx in ("pid_index", "fork_index"):
        d = getattr(F, idx, {})
        for k in [k for k, v in d.items() if v[0] == name]: del d[k]
    F.quarantine = getattr(F, "quarantine", set()) - {name}
def run(trace, theft=True):
    name = "fv-%d" % random.getrandbits(40); D = Device(name, A); X = Clone(D) if theft else None
    log = []; quarantined = False
    for a in trace:
        who = a[0]
        try:
            if a == "Dfull":
                q = dev_req(D, A.pid); _, rep = ask(D, fog_dev, q); dev_done(D, rep); log.append(("D", "ok"))
            elif a == "DfullLost":
                q = dev_req(D, A.pid); ask(D, fog_dev, q); log.append(("D", "lost"))      # processed by the fog, reply dropped
            elif a == "Dfast":
                try:
                    qf = dev_fast_req(D); _, rf = ask(D, fog_fast, qf); dev_fast_done(D, rf); log.append(("D", "ok"))
                except ForkDetected: raise
                except ValueError:                                                     # refused -> fall back to full path
                    q = dev_req(D, A.pid); _, rep = ask(D, fog_dev, q); dev_done(D, rep); log.append(("D", "ok-fallback"))
            elif a == "Xfull":
                q = dev_req(X, A.pid); _, rep = ask(X, fog_dev, q); dev_done(X, rep); log.append(("X", "ok"))
            elif a == "Xfast":
                qf = dev_fast_req(X); _, rf = ask(X, fog_fast, qf); dev_fast_done(X, rf); log.append(("X", "ok"))
        except ForkDetected: log.append((who, "fork")); quarantined = True
        except ValueError as e: log.append((who, "rej:" + str(e)[:30]))
    q_flag = name in getattr(A, "quarantine", set()); cleanup(A, name)
    return log, q_flag or quarantined
viol = {"P1": [], "P2": [], "P3": [], "P4": []}; n = 0; t0 = time.time()
def check(tr):
        log, qf = run(tr)
        lastX = max([i for i, (w, r) in enumerate(log) if w == "X" and r == "ok"], default=None)
        if lastX is not None:
            dcont = [i for i, (w, r) in enumerate(log) if w == "D" and i > lastX and r in ("ok", "ok-fallback", "lost", "fork")]
            if dcont:
                j = dcont[0]
                if any(w == "X" and r == "ok" for w, r in log[j + 1:]): viol["P1"].append((tr, log))
                if any(w == "X" for w, r in log[j + 1:]) and not qf: viol["P2"].append((tr, log))
        firstX = min([i for i, (w, r) in enumerate(log) if w == "X" and r == "ok"], default=None)
        if firstX is not None and any(w == "D" and r.startswith("rej") for w, r in log[firstX + 1:]) and not qf:
            viol["P4"].append((tr, log))
for L in range(1, DEPTH + 1):
    for tr in itertools.product(ACTS, repeat=L): n += 1; check(tr)
EXT = dict(long_prefix=0, random=0)
for k in range(1, 21):                               # adversary k steps ahead (k up to 20 > H_HIST), all full/fast mixes for k<=6
    mixes = itertools.product(["Xfull", "Xfast"], repeat=k) if k <= 6 else [tuple(random.choice(["Xfull", "Xfast"]) for _ in range(k)) for _ in range(40)]
    for pre in mixes:
        for suf in itertools.product(["Dfull", "Dfast", "DfullLost"], ["Xfull", "Xfast", "Dfull"]):
            n += 1; EXT["long_prefix"] += 1; check(tuple(pre) + suf)
rng = random.Random(7)
for _ in range(int(sys.argv[4]) if len(sys.argv) > 4 else 3000):  # random traces of length 10..30
    tr = tuple(rng.choice(ACTS) for _ in range(rng.randint(10, 30))); n += 1; EXT["random"] += 1; check(tr)
for L in range(1, DEPTH + 2):
    for tr in itertools.product(["Dfull", "Dfast", "DfullLost"], repeat=L):
        n += 1; log, qf = run(tr, theft=False)
        if qf or any(r.startswith("rej") or r == "fork" for w, r in log): viol["P3"].append((tr, log))
res = dict(depth=DEPTH, variant=(MUT or "impl"), extended=EXT, traces=n, seconds=round(time.time() - t0, 1), violations={k: len(v) for k, v in viol.items()},
           examples={k: [list(map(str, x)) for x in v[:3]] for k, v in viol.items()})
print(json.dumps(res, indent=1)); json.dump(res, open("fork_bmc_%s.json" % (MUT or "impl"), "w"), indent=1)
