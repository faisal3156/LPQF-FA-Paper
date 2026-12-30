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
_CLOCK = [0]
def now_ms(): return int(time.time() * 1000) + _CLOCK[0]          # simulated clock: a device gives up after the window
def give_up(): _CLOCK[0] += DT_MS + 1
ta = TA(); A, B = Fog("A", ta), Fog("B", ta); A.join(B); B.join(A)
MUT = sys.argv[3] if len(sys.argv) > 3 else ""
if MUT == "nofirstbind":                              # mutant 6: a full first use does not bind the grace step (rev. C rule)
    FIRST_BIND = False
if MUT == "noretrybind":                              # mutant 5: retry binding disabled (rev. B grace rule)
    RETRY_BIND = False
if MUT == "noretx":                                   # mutant 4 (negative control): no reply cache, new request on every retry
    def rc_get(F, msg): return None
    def _pending(D, kind, pid_F): return None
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
DEPTH = int(sys.argv[2]); ACTS = ["Dfull", "Dfast", "DfullLost", "Xfull", "Xfast", "Xorig", "Mforge", "Xsync"]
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
    global WITHHELD; WITHHELD = []
    name = "fv-%d" % random.getrandbits(40); D = Device(name, A); X = Clone(D) if theft else None; D0 = Clone(D) if theft else None
    log = []; quarantined = False; known = theft     # known: the device's current key is known to the adversary
    for a in trace:
        who = a[0]
        try:
            if a == "Dfull":
                q = dev_req(D, A.pid); _, rep = ask(D, fog_dev, q); dev_done(D, rep); log.append(("D", "ok")); known = False
            elif a == "Mforge":                       # adversary answers the device's fast request itself (fast reply keyed by K_D)
                if known:
                    try: qf = dev_fast_req(D)
                    except ValueError: qf = None
                    if qf is not None:
                        st = D._fst; NFx = os.urandom(16); Kix = HKDF(st["K"], st["N"] + NFx, b"LPQF-FA fast", 32)
                        dev_fast_done(D, frame(11, NFx + HMAC(Kix, b"FF", st["body"], NFx))); log.append(("M", "forged"))
                    else: log.append(("M", "noop"))
                else: log.append(("M", "noop"))
            elif a == "Xsync":                        # adversary re-copies the device's state when it knows the device's key
                if known: X = Clone(D); log.append(("S", "sync"))
                else: log.append(("S", "noop"))
            elif a == "DfullLost":                    # processed by the fog, reply and retransmissions lost; device gives up
                q = dev_req(D, A.pid); ask(D, fog_dev, q); log.append(("D", "lost")); give_up()
            elif a == "DfullRetx":                    # reply lost; identical retransmission answered from the reply cache
                q = dev_req(D, A.pid); ask(D, fog_dev, q); q = dev_req(D, A.pid); _, rep = ask(D, fog_dev, q); dev_done(D, rep); log.append(("D", "ok"))
            elif a in ("DwRetx", "DwGiveup", "DfwGiveup"):   # network withholds the request (kept for later delivery)
                fast = a == "DfwGiveup"
                if fast:
                    try: q = dev_fast_req(D)
                    except ValueError: fast = False            # a full request is pending: the device retries on the full path
                if not fast: q = dev_req(D, A.pid)
                WITHHELD.append((fast, q))
                if a != "DwRetx": give_up()           # device waits out the window, then sends a new request
                try:
                    if fast:
                        qf = dev_fast_req(D); _, rf = ask(D, fog_fast, qf); dev_fast_done(D, rf)
                    else:
                        q2 = dev_req(D, A.pid); _, rep = ask(D, fog_dev, q2); dev_done(D, rep)
                    log.append(("D", "ok"))
                except ForkDetected: raise
                except ValueError:
                    q2 = dev_req(D, A.pid); _, rep = ask(D, fog_dev, q2); dev_done(D, rep); log.append(("D", "ok-fallback"))
            elif a == "Ndeliver":                     # network adversary delivers the most recently withheld request
                if WITHHELD:
                    fast, q = WITHHELD.pop()
                    try: (fog_fast if fast else fog_dev)(A, q); log.append(("N", "delivered"))
                    except ForkDetected: raise
                    except (UnknownPseudonym, ValueError): log.append(("N", "rejected"))
            elif a == "Dfast":
                try:
                    qf = dev_fast_req(D); _, rf = ask(D, fog_fast, qf); dev_fast_done(D, rf); log.append(("D", "okfast"))
                except ForkDetected: raise
                except ValueError:                                                     # refused -> fall back to full path
                    q = dev_req(D, A.pid); _, rep = ask(D, fog_dev, q); dev_done(D, rep); log.append(("D", "ok-fallback")); known = False
            elif a == "Xfull":
                q = dev_req(X, A.pid); _, rep = ask(X, fog_dev, q); dev_done(X, rep); log.append(("X", "ok"))
            elif a == "Xorig":                        # thief re-uses its untouched copy of the stolen state (full path)
                X0 = Clone(D0); q = dev_req(X0, A.pid); _, rep = ask(X0, fog_dev, q); dev_done(X0, rep); X = X0; log.append(("X", "ok"))
            elif a == "Xfast":
                qf = dev_fast_req(X); _, rf = ask(X, fog_fast, qf); dev_fast_done(X, rf); log.append(("X", "ok"))
        except ForkDetected: log.append((who, "fork")); quarantined = True
        except ValueError as e: log.append((who, "rej:" + str(e)[:30]))
    q_flag = name in getattr(A, "quarantine", set()); cleanup(A, name)
    return log, q_flag or quarantined
viol = {"P1": [], "P2": [], "P3": [], "P4": [], "PersistGame": [], "PersistRev": [], "P2_nonevict": [], "PersistAny": [], "MissAny": []}; n = 0; t0 = time.time()
def check(tr):
        log, qf = run(tr)
        lastX = max([i for i, (w, r) in enumerate(log) if w == "X" and r == "ok"], default=None); lastX_t = lastX
        if lastX is not None:
            dcont = [i for i, (w, r) in enumerate(log) if w == "D" and i > lastX and r in ("ok", "ok-fallback", "lost", "fork")]
            if dcont:
                j = dcont[0]
                if any(w == "X" and r == "ok" for w, r in log[j + 1:]): viol["P1"].append((tr, log))
                if any(w == "X" for w, r in log[j + 1:]) and not qf:
                    viol["P2"].append((tr, log))       # any later attempt of the thief, unreported
                    # Miss as defined in the game: a later attempt on the thief's branch (Xfull/Xfast continue it; Xorig re-uses an old step),
                    # excluding Evict (four or more lost replies of the legitimate device after the thief's last acceptance)
                    branch = any(tr[k] in ("Xfull", "Xfast") and "Xsync" not in tr[lastX_t + 1:k] for k in range(j + 1, len(tr)))
                    lost = sum(1 for w, r in log[lastX + 1:] if w == "D" and r == "lost")
                    if branch and lost < 4: viol["P2_nonevict"].append((tr, log))
        if lastX is not None:                          # limitation check: Miss w.r.t. ANY legitimate contact (fast included)
            dc2 = [i for i, (w, r) in enumerate(log) if w == "D" and i > lastX and r in ("ok", "okfast", "ok-fallback", "lost", "fork")]
            if dc2 and not qf and any(tr[k] in ("Xfull", "Xfast") and "Xsync" not in tr[lastX_t + 1:k] for k in range(dc2[0] + 1, len(tr))) and \
               sum(1 for w, r in log[lastX + 1:] if w == "D" and r == "lost") < 4: viol["MissAny"].append((tr, log))
        xs = [i for i, (w, r) in enumerate(log) if w == "X" and r == "ok"]
        for i in xs:                                   # limitation check: Persist w.r.t. ANY legitimate contact (fast included)
            d = [j for j, (w, r) in enumerate(log) if w == "D" and j > i and r in ("ok", "okfast", "ok-fallback", "lost", "fork")]
            if d and log[d[0]][1] != "fork" and any(w == "X" and r == "ok" for w, r in log[d[0] + 1:]):
                viol["PersistAny"].append((tr, log)); break
        for i in xs:                                   # game-level Persist (rev. D): next legitimate FULL-path contact
            d = [j for j, (w, r) in enumerate(log) if w == "D" and j > i and r in ("ok", "ok-fallback", "lost", "fork")]
            if d and log[d[0]][1] != "fork" and any(w == "X" and r == "ok" for w, r in log[d[0] + 1:]):
                viol["PersistGame"].append((tr, log)); break
        for i in xs:                                   # revised Persist: re-entry after a delivered legitimate contact must be reported at the next contact
            d = [j for j, (w, r) in enumerate(log) if w == "D" and j > i and r in ("ok", "ok-fallback", "lost", "fork")]
            if not d or log[d[0]][1] in ("fork", "lost"): continue
            again = [j for j, (w, r) in enumerate(log) if w == "X" and r == "ok" and j > d[0]]
            if not again: continue
            nxt = [j for j, (w, r) in enumerate(log) if w == "D" and j > again[0] and r in ("ok", "ok-fallback", "lost", "fork")]
            if nxt and log[nxt[0]][1] != "fork": viol["PersistRev"].append((tr, log)); break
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
def benign(tr):
    log, qf = run(tr, theft=False)
    if qf or any(r == "fork" or (w == "D" and r.startswith("rej")) for w, r in log): viol["P3"].append((tr, log))
for L in range(1, DEPTH + 2):
    for tr in itertools.product(["Dfull", "Dfast", "DfullLost"], repeat=L): n += 1; benign(tr)
# benign device with a key-less NETWORK adversary that withholds requests and delivers them later (no theft)
NACTS = ["Dfull", "Dfast", "DfullLost", "DfullRetx", "DwRetx", "DwGiveup", "DfwGiveup", "Ndeliver"]; NET_N = 0
for L in range(1, 6):
    for tr in itertools.product(NACTS, repeat=L): n += 1; NET_N += 1; benign(tr)
for _ in range(2000):
    tr = tuple(rng.choice(NACTS) for _ in range(rng.randint(6, 20))); n += 1; NET_N += 1; benign(tr)
EXT["network_benign"] = NET_N
res = dict(depth=DEPTH, variant=(MUT or "impl"), extended=EXT, traces=n, seconds=round(time.time() - t0, 1), violations={k: len(v) for k, v in viol.items()},
           examples={k: [list(map(str, x)) for x in v[:3]] for k, v in viol.items()})
print(json.dumps(res, indent=1)); json.dump(res, open("fork_bmc_%s.json" % (MUT or "impl"), "w"), indent=1)
