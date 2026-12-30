# %% [markdown]
# ## 4. Negative conformance tests on the real implementation (ML-KEM/ML-DSA, no stand-ins)
# Each attack is attempted `N_ATT` times. "Success" means a party accepted a session/authentication it should have rejected, or the adversary derived a session key.

# %%
N_ATT = 200 if QUICK else 2000
_CLOCK = [0]
_now_orig = now_ms
def now_ms(): return int(time.time() * 1000) + _CLOCK[0]
def fresh_world():
    ta = TA(); A, B, C = Fog("A", ta), Fog("B", ta), Fog("C", ta)
    for x in (A, B, C):
        for y in (A, B, C):
            if x is not y: x.join(y)
    return ta, A, B, C
def attempt(fn):
    try: return bool(fn())
    except (ValueError, KeyError, Exception): return False

ATT = {}
SANITY = dict(bad=0)   # sanity checks of key-recomputation attacks (must stay 0; checked after the loop)
ta, A, B, C = fresh_world()
def flip(b, lo=4, hi=None):
    b = bytearray(b); i = random.randrange(lo, hi or len(b)); b[i] ^= 1 << random.randrange(8); return bytes(b)

# (1) replay of M1 inside the window, (2) after the window
def a_replay_in():
    st, m1 = f2f_m1(A, B.pid); f2f_m2(B, m1); f2f_m2(B, m1); return True
def a_replay_out():
    st, m1 = f2f_m1(A, B.pid); _CLOCK[0] += 3000
    try: f2f_m2(B, m1); return True
    finally: _CLOCK[0] -= 3000
# (3) impersonation of A without dk_A: adversary runs the protocol as "A" with its own keys
def a_imp_A():
    E = Fog("Eve", ta); E.pid = A.pid; E.dir = dict(A.dir)       # knows all public data, not dk_A
    st, m1 = f2f_m1(E, B.pid); stB, m2 = f2f_m2(B, m1)
    try: _, m3 = f2f_m3(E, st, m2)                                # fails: cannot decapsulate ct_A
    except ValueError: m3 = frame(3, os.urandom(32))
    f2f_done(B, stB, m3); return True
# (4) impersonation of B to A without dk_B (also KCI: adversary knows dk_A)
def a_imp_B_kci():
    st, m1 = f2f_m1(A, B.pid)
    E = Fog("Eve", ta); E.pid = B.pid; E.dk = os.urandom(1632); E.dir = dict(B.dir); E.dir[A.pid] = A.ek
    E.nc = NonceCache()
    stE, m2 = f2f_m2(E, m1)              # wrong ss_B -> A rejects tau_B
    f2f_m3(A, st, m2); return True
# (5) MITM random modification of M1 / M2
def a_mod_m1():
    st, m1 = f2f_m1(A, B.pid); stB, m2 = f2f_m2(B, flip(m1)); sA, m3 = f2f_m3(A, st, m2); f2f_done(B, stB, m3); return True
def a_mod_m2():
    st, m1 = f2f_m1(A, B.pid); stB, m2 = f2f_m2(B, m1); sA, m3 = f2f_m3(A, st, flip(m2)); f2f_done(B, stB, m3); return True
# (6) KEM-key substitution: replace ek_e by an adversary key; success if both accept or adversary learns Ks
def a_kem_sub():
    st, m1 = f2f_m1(A, B.pid); ekX, dkX = KEM512.keygen()
    b = bytearray(unframe(m1, 1)); b[56:856] = ekX; m1x = frame(1, bytes(b))
    stB, m2 = f2f_m2(B, m1x); sA, m3 = f2f_m3(A, st, m2); f2f_done(B, stB, m3); return True
# (7) ticket forgery, (8) R1 replay, (9) stolen ticket without K_res
sAB, _, _ = f2f_full(A, B)
def a_tk_forge():
    s = dict(sAB); s["tk"] = os.urandom(84); st, r1 = ra_r1(A, s); ra_r2(B, r1); return True
def a_r1_replay():
    s, _, _ = f2f_full(A, B); st, r1 = ra_r1(A, s); ra_r2(B, r1); ra_r2(B, r1); return True
def a_tk_theft():
    s, _, _ = f2f_full(A, B); s2 = dict(s); s2["Kres"] = os.urandom(32); st, r1 = ra_r1(A, s2); ra_r2(B, r1); return True
# (10) device impersonation without K_D, (11) rogue fog without dk_F
devE = Device("victim", A)
def a_dev_imp():
    class Fake: pass
    X = Fake(); X.K = os.urandom(32); X.t = devE.t; X.home = A.pid; X.dir = devE.dir; X.pid = lambda: devE.pid()
    q = dev_req(X, A.pid); fog_dev(A, q); return True
def a_rogue_fog():
    q = dev_req(devE, A.pid)
    import copy
    Rogue = Fog("rogue", ta); Rogue.pid = A.pid; Rogue.devices = copy.deepcopy(A.devices); Rogue.pid_index = dict(A.pid_index)   # even with the DB, lacks dk_A
    try: _, rep = fog_dev(Rogue, q)
    except ValueError: rep = frame(7, os.urandom(16), os.urandom(32))
    dev_done(devE, rep); return True
# (12) handover compromise containment: everything F_B learnt about the device is useless at F_A and F_C
f2f_full(B, A); f2f_full(A, B); f2f_full(C, A); f2f_full(A, C)
devH = Device("mobile", A)
def a_handover_leak():
    qh = dev_req(devH, B.pid); Kh_seen = {}
    lk = make_home_lookup(A, B)
    def spy(P, pv):
        r = lk(P, pv); Kh_seen["k"] = r[2]; Kh_seen["t"] = r[1]; return r
    Ki, rep = fog_dev(B, qh, spy); dev_done(devH, rep)
    class Fake: pass
    X = Fake(); X.home = A.pid; X.dir = devH.dir; X.t = devH.t
    X.K = Kh_seen["k"]                                   # adversary uses the leaked handover key as if it were K_D
    X.pid = lambda: devH.pid()                           # strongest case: adversary even knows the next real pseudonym
    ok = 0
    for target in (A, C):
        try:
            q = dev_req(X, target.pid); fog_dev(target, q, make_home_lookup(A, target) if target is not A else None); ok += 1
        except Exception: pass
    return ok > 0
# (13) forward secrecy of F2F: later compromise of BOTH static keys does not reveal the session key
def a_f2f_fs():
    st, m1 = f2f_m1(A, B.pid); stB, m2 = f2f_m2(B, m1); sA, m3 = f2f_m3(A, st, m2); f2f_done(B, stB, m3)
    b1 = unframe(m1, 1); b2 = unframe(m2, 2)
    ss_B = KEM512.decaps(B.dk, b1[856:1624]); ss_A = KEM512.decaps(A.dk, b2[808:1576])   # compromised static keys
    th = H(kbind(A.ek, B.ek), b1, b2[:16], b2[16:32], b2[32:40], b2[40:808], b2[808:1576])
    if th != stB["th"]: SANITY["bad"] += 1                      # sanity: the adversary's transcript is the real one
    for guess in (bytes(32), os.urandom(32)):                 # ephemeral secret erased -> must guess ss_e
        if HKDF(ss_B + guess + ss_A, th, b"LPQF-FA v2 F2F", 96)[:32] == sA["Ks"]: return True
    return False
# (14) forward secrecy of the device credential: compromise of dk_F and the CURRENT device key after the session
devF = Device("fs-dev", A)
def _req_keys(F, q):
    """Decapsulate a recorded full request with whatever key the fog used for it (fog key compromise)."""
    b = unframe(q, 6)[:-32]; E = struct.unpack(">I", b[56:60])[0]; ek, dk = fog_keys_for(F, E)
    return b, KEM512.decaps(dk, b[60:828]), ek
def a_dev_fs():
    q = dev_req(devF, A.pid); Ki, rep = fog_dev(A, q); dev_done(devF, rep)
    b, ss, ek = _req_keys(A, q); NF = unframe(rep, 7)[:16]                 # fog decapsulation key compromised
    return d2f_ki(ss, devF.K, b[32:48], NF, ek) == Ki   # current (ratcheted) device key
def a_dev_fs_fog():
    """Fog database compromised one epoch later (after the device's next authentication)."""
    q = dev_req(devF, A.pid); Ki, rep = fog_dev(A, q); dev_done(devF, rep)
    q2 = dev_req(devF, A.pid); _, rep2 = fog_dev(A, q2); dev_done(devF, rep2)
    b, ss, ek = _req_keys(A, q); NF = unframe(rep, 7)[:16]
    r = A.devices["fs-dev"]; cands = [r["K"]] + ([r["prev"][1]] if r.get("prev") else [])
    return any(d2f_ki(ss, k, b[32:48], NF, ek) == Ki for k in cands)
# (14c) fast-path device impersonation and replay, (14d) post-compromise healing by the KEM ratchet
devP = Device("pcs-dev", A)
def a_fast_imp():
    class Fake: pass
    X = Fake(); X.K = os.urandom(32); X.t = devP.t; X.home = A.pid; X.pid = lambda: devP.pid()
    q = dev_fast_req(X); fog_fast(A, q); return True
def a_fast_replay():
    """Immediate replay of an accepted fast request; success = the fog's state changes (the reply cache may resend the reply)."""
    q = dev_fast_req(devP); _, rep = fog_fast(A, q); dev_fast_done(devP, rep)
    before = (A.devices["pcs-dev"]["t"], A.devices["pcs-dev"]["K"]); fog_fast(A, q)
    return (A.devices["pcs-dev"]["t"], A.devices["pcs-dev"]["K"]) != before
def a_pcs():
    """Passive adversary steals the device credential, then ONE full (KEM) authentication happens;
    success = adversary derives the key of the next fast-path session."""
    stolen, t0 = devP.K, devP.t
    q = dev_req(devP, A.pid); _, rep = fog_dev(A, q); dev_done(devP, rep)            # healing step (adversary sees q, rep)
    guess = ratchet(stolen)                                                           # best guess without the KEM secret
    qf = dev_fast_req(devP); Kf, repf = fog_fast(A, qf); dev_fast_done(devP, repf)
    b = unframe(qf, 10)[:-32]; NF = unframe(repf, 11)[:16]
    return HKDF(guess, b[32:48] + NF, b"LPQF-FA fast", 32) == Kf
# sanity check: the key-recomputation formula used by the forward-secrecy attacks is the protocol's own
_dS = Device("sanity", A); _K0 = _dS.K; _q = dev_req(_dS, A.pid); _Ki, _rep = fog_dev(A, _q); dev_done(_dS, _rep)
_b, _ss, _ek = _req_keys(A, _q); assert d2f_ki(_ss, _K0, _b[32:48], unframe(_rep, 7)[:16], _ek) == _Ki
# (14e) ACTIVE post-compromise attack: the adversary steals K_D and runs the next full authentication itself
# (it can encapsulate to ek_F and compute the MAC). Success = the adversary still holds a working credential
# after the honest device's next contact. Expected outcome: either the honest device's request (grace step)
# re-heals the state and the adversary's branch becomes "suspect" (fork detected when it is used), or the
# honest request hits a used step (fork detected immediately). Both cases end the adversary's access.
class _Clone:
    """State compromise (CorruptDev): the adversary copies the ratchet state K_D^(t). K_id stays in the device's secure
    element. During the compromise window the adversary may use the secure element as an oracle (oracle_of = device);
    se_extracted models physical extraction of K_id as well."""
    def __init__(s, D, se_extracted=False, oracle_of=None):
        s.K, s.t, s.home, s.dir, s.name = D.K, D.t, D.home, dict(D.dir), D.name   # the stolen state includes the device identifier
        s.Kid = D.Kid if se_extracted else os.urandom(32); s.oracle = oracle_of
    def pid(s): return HMAC(s.K, b"pid", u64(s.t))[:16]
    def se_tag(s, cookie, pid_F, P): return (s.oracle.se_tag if s.oracle else (lambda c, f, p: idtag(s.Kid, c, f, p)))(cookie, pid_F, P)
def _full(Dv, F=None):
    """One full device authentication; on an identity-proof challenge the party answers with its (secure-element) tag."""
    F = F or A; q = dev_req(Dv, F.pid)
    try: _, rep = fog_dev(F, q)
    except UnknownPseudonym as e: respond_unknown(Dv, F, e)      # raises ForkDetected or ValueError
    dev_done(Dv, rep)
FORK = dict(detected=0, total=0)
def _active_pcs(steps_ahead, se_extracted=False):
    D = Device("apcs-%d" % random.getrandbits(32), A); X = _Clone(D, se_extracted)   # X holds a stolen copy of K_D
    for _ in range(steps_ahead): _full(X)                                          # adversary authenticates first
    FORK["total"] += 1
    try: _full(D)                                                                  # honest device's next contact
    except ForkDetected: FORK["detected"] += 1
    except ValueError: pass
    try: _full(X); return True                                                     # adversary tries to continue
    except ForkDetected: FORK["detected"] += 1; return False
def a_active_pcs_fast():
    """Adversary one step ahead; the legitimate device's next contact is a fast-path request on the grace step."""
    D = Device("apcsf-%d" % random.getrandbits(32), A); X = _Clone(D)
    _full(X); FORK["total"] += 1
    try:
        qf = dev_fast_req(D); _, rf = fog_fast(A, qf); dev_fast_done(D, rf)
    except ValueError:                                     # refused: the device falls back to a full (healing) authentication
        try: _full(D)
        except ForkDetected: FORK["detected"] += 1
    try: _full(X); return True
    except ForkDetected: FORK["detected"] += 1; return False
def a_active_pcs1(): return _active_pcs(1)
def a_active_pcs3(): return _active_pcs(3)
def a_active_pcs12(): return _active_pcs(12)   # beyond the H_HIST=8 pseudonym history: caught by the challenged identity proof
def a_active_pcs12_se(): return _active_pcs(12, se_extracted=True)   # K_id extracted too: access still ends at the device's contact
QUAR = dict(forced=0, total=0)
def _heal_and_move_on(D):
    for _ in range(H_HIST + 1): _full(D)            # within the history, a used-step request would (rightly) report the theft
def _idproof_cost_us(n=300):
    """Fog cost of rejecting a forged identity proof that carries a VALID (freshly obtained) cookie: cookie check, decapsulation,
    AEAD open; independent of the number of registered devices."""
    D = Device("cost-%d" % random.getrandbits(32), A); ts = []
    for _ in range(n):
        P = os.urandom(16); body = P + D.home + os.urandom(16) + u64(now_ms()) + u32(EPOCH_STATIC) + os.urandom(768) + os.urandom(16)
        try: fog_dev(A, frame(6, body, os.urandom(32)))
        except UnknownPseudonym as e: m = dev_idproof(_Clone(D), e.cookie, A.pid, P)
        t0 = time.perf_counter()
        try: fog_idproof(A, m)
        except ValueError: pass
        ts.append((time.perf_counter() - t0) * 1e6)
    return float(np.median(ts))
def a_forced_quarantine():
    """After healing and H further steps, an adversary that stole only the ratchet state (not K_id) sends a request under its
    now-unknown pseudonym and answers the challenge itself. Success = the fog quarantines the device (DoS after healing)."""
    D = Device("fq-%d" % random.getrandbits(32), A); X = _Clone(D); _heal_and_move_on(D); QUAR["total"] += 1
    try: _full(X)
    except ForkDetected: QUAR["forced"] += 1; return True
    except ValueError: pass
    return False
def a_forced_quarantine_oracle():
    """Firmware compromise: while it controls the device, the adversary obtains challenges (under fresh unknown pseudonyms) and
    has the secure element answer them, storing the proofs. After healing (and simulated time) it replays them."""
    D = Device("fqo-%d" % random.getrandbits(32), A); X = _Clone(D, oracle_of=D); stored = []
    for _ in range(4):
        P = os.urandom(16); body = P + D.home + os.urandom(16) + u64(now_ms()) + u32(EPOCH_STATIC) + os.urandom(768) + os.urandom(16)
        try: fog_dev(A, frame(6, body, os.urandom(32)))
        except UnknownPseudonym as e: stored.append(dev_idproof(D, e.cookie, A.pid, P))   # the secure element answers (oracle)
        except ValueError: pass
    X.oracle = None                                   # compromise window ends; the device heals and moves on
    _heal_and_move_on(D); _CLOCK[0] += 60_000; QUAR["total"] += 1
    try:
        for m in stored: fog_idproof(A, m)
    except ForkDetected: QUAR["forced"] += 1; return True
    except ValueError: pass
    finally: _CLOCK[0] -= 60_000
    return False
# (14f) passive replay after the device has moved on: the recorded request's step is now in the fork history.
# Success = the fog changes the device's state OR quarantines the device (a key-less outsider must never force a quarantine).
def a_replay_moved_on(after_window=False):
    D = Device("rp-%d" % random.getrandbits(32), A)
    fast = random.random() < 0.5
    if fast: q = dev_fast_req(D); _, r = fog_fast(A, q); dev_fast_done(D, r)        # recorded by the eavesdropper
    else: q = dev_req(D, A.pid); _, r = fog_dev(A, q); dev_done(D, r)
    q2 = dev_req(D, A.pid); _, r2 = fog_dev(A, q2); dev_done(D, r2)                 # device moves on one (full) step
    if after_window: _CLOCK[0] += RC_MS + 1000                                      # beyond the window and the reply cache
    before = (A.devices[D.name]["t"], A.devices[D.name]["K"])
    try:
        (fog_fast if fast else fog_dev)(A, q)          # inside the cache lifetime the fog only resends the reply it already sent
        return (A.devices[D.name]["t"], A.devices[D.name]["K"]) != before            # success only if the fog's state changed
    except ForkDetected: return True                                                # quarantined by a replay: attack succeeded
    except (UnknownPseudonym, ValueError): return False
    finally:
        if after_window: _CLOCK[0] -= RC_MS + 1000
def a_replay_moved_on_in(): return a_replay_moved_on(False)
def a_replay_moved_on_out(): return a_replay_moved_on(True)
# (14g) epoch-key healing. A passive adversary steals K_D and ALSO the home fog's decapsulation key of the current epoch.
# It follows every step it can (decapsulating with the leaked key). Success = it derives the session key of a fast step after
# the device's full steps. Healing must resume once the device encapsulates under a key the adversary does not hold.
def _follow(K_adv, q, rep, leaked):
    """Adversary's update of a stolen credential from a recorded full home step; None if it cannot decapsulate."""
    b = unframe(q, 6)[:-32]; E = struct.unpack(">I", b[56:60])[0]
    if E not in leaked: return None
    return ratchet(K_adv, KEM512.decaps(leaked[E], b[60:828]))
def _epoch_exposure(steps_next_epoch):
    D = Device("ep-%d" % random.getrandbits(32), A); e = fog_epoch_keys(A)
    leaked = {e: A.dek[e][1]}                        # exposure of ONE epoch decapsulation key
    K = D.K
    _CLOCK[0] += DEV_EPOCH_MS * steps_next_epoch[0]  # 0: healing in the same epoch (control), 1: next epoch
    try:
        for _ in range(steps_next_epoch[1]):
            q = dev_req(D, A.pid); _, rep = fog_dev(A, q); dev_done(D, rep)
            K = _follow(K, q, rep, leaked) if K is not None else None
        qf = dev_fast_req(D); Kf, rf = fog_fast(A, qf); dev_fast_done(D, rf)
        if K is None: return False
        bf = unframe(qf, 10)[:-32]; NF = unframe(rf, 11)[:16]
        return HKDF(K, bf[32:48] + NF, b"LPQF-FA fast", 32) == Kf
    finally: _CLOCK[0] -= DEV_EPOCH_MS * steps_next_epoch[0]
def a_epoch_heal_next(): return _epoch_exposure((1, 2))   # epoch e key leaked; two full steps in epoch e+1 -> healed
def a_epoch_same_ctrl(): return _epoch_exposure((0, 1))   # control: healing step under the leaked key -> no healing (expected)
def a_static_leak_heal():
    """Long-term key leaked (not the epoch key): healing by a step under the epoch key is unaffected."""
    D = Device("sl-%d" % random.getrandbits(32), A); K = D.K
    q = dev_req(D, A.pid); _, rep = fog_dev(A, q); dev_done(D, rep)
    K = _follow(K, q, rep, {EPOCH_STATIC: A.dk})
    return K is not None
def a_epoch_forged_delivery():
    """Active adversary without K_i replaces the delivered epoch key by its own; success = the device accepts it."""
    D = Device("fd-%d" % random.getrandbits(32), A); _CLOCK[0] += DEV_EPOCH_MS
    try:
        q = dev_req(D, A.pid); _, rep = fog_dev(A, q)
        b = unframe(rep, 7)
        if len(b) != 48 + 804: SANITY["bad"] += 1; return False
        ekX, _ = KEM512.keygen(); forged = frame(7, b[:20] + ekX + b[-32:])
        try: dev_done(D, forged)
        except ValueError: return False
        return D.ep[1] == ekX
    finally: _CLOCK[0] -= DEV_EPOCH_MS
def legit_epochs(n_auth=12):
    """Legitimate device across epoch changes, including an absence of three epochs (fallback to the long-term key) and lost
    replies. Returns the number of false rejections or alarms."""
    LF = Fog("L-%d" % random.getrandbits(32), ta)          # own fog: the simulated clock jumps must not affect other tests
    D = Device("le-%d" % random.getrandbits(32), LF); bad = 0; shift = 0
    try:
        for i in range(n_auth):
            if i in (3, 6): _CLOCK[0] += DEV_EPOCH_MS; shift += DEV_EPOCH_MS
            if i == 9: _CLOCK[0] += 3 * DEV_EPOCH_MS; shift += 3 * DEV_EPOCH_MS
            try:
                q = dev_req(D, LF.pid); _, rep = fog_dev(LF, q)
                if random.random() < 0.2: continue                   # reply lost
                dev_done(D, rep)
            except (ValueError, ForkDetected): bad += 1
        try:
            qf = dev_fast_req(D); _, rf = fog_fast(LF, qf); dev_fast_done(D, rf)
        except ValueError:
            try: q = dev_req(D, LF.pid); _, rep = fog_dev(LF, q); dev_done(D, rep)
            except (ValueError, ForkDetected): bad += 1
    finally: _CLOCK[0] -= shift
    return bad
# (14h) delayed delivery by a key-less network adversary: it withholds one of the device's requests and delivers it later,
# after the device has moved on (grace step) or advanced two steps (used step). Success = a false quarantine, or a later
# request of the legitimate device being rejected.
def _delayed(kind, give_up):
    D = Device("dl-%d" % random.getrandbits(32), A); shift = 0
    try:
        if kind == "grace":
            q1 = dev_req(D, A.pid)                                   # withheld by the adversary
            if give_up: _CLOCK[0] += DT_MS + 1; shift += DT_MS + 1   # device gives up after the window: new request
            q2 = dev_req(D, A.pid); _, r2 = fog_dev(A, q2); dev_done(D, r2)
            try: fog_dev(A, q1)
            except (ValueError, ForkDetected): pass
        else:
            q1 = dev_fast_req(D)
            if give_up: _CLOCK[0] += DT_MS + 1; shift += DT_MS + 1
            q2 = dev_fast_req(D); _, r2 = fog_fast(A, q2); dev_fast_done(D, r2)
            q3 = dev_fast_req(D); _, r3 = fog_fast(A, q3); dev_fast_done(D, r3)
            try: fog_fast(A, q1)
            except (ValueError, ForkDetected): pass
        if D.name in getattr(A, "quarantine", set()): return True
        try: q = dev_req(D, A.pid); _, r = fog_dev(A, q); dev_done(D, r)
        except (ValueError, ForkDetected): return True
        return False
    finally: _CLOCK[0] -= shift
def a_delay_grace_retx(): return _delayed("grace", False)
def a_delay_grace_new(): return _delayed("grace", True)
def a_delay_used_retx(): return _delayed("used", False)
def a_delay_used_new(): return _delayed("used", True)
# (14i) retry binding. (a) The thief authenticates first with the stolen state, the device heals through the grace step,
# and the thief then re-uses its ORIGINAL stolen copy of the grace step: the fog has already accepted one heal of that step
# with a different ciphertext, so this is a second holder -> alarm. (b) The thief copies the device's ciphertext from an
# observed request to pass as the device's retry, but cannot compute the possession tag without the KEM secret.
def a_reentry_after_heal():
    D = Device("reent-%d" % random.getrandbits(32), A); X0 = _Clone(D); X = _Clone(D)
    _full(X)                                        # thief first: the fog advances on the thief's branch
    try: _full(D)                                   # device heals through the grace step
    except (ForkDetected, ValueError): pass
    FORK["total"] += 1
    try: _full(_Clone(X0)); return True              # thief re-enters with its original copy of the grace step
    except ForkDetected: FORK["detected"] += 1; return False
def _forge_full(X, c, E, ek_F, tag_fn):
    N, T = os.urandom(16), now_ms(); P = X.pid()
    body = P + X.home + N + u64(T) + u32(E) + c + tag_fn(N, T)
    return frame(6, body, HMAC(dmac_key(X.K), b"D", A.pid, H(ek_F), body))
def a_ct_copy():
    D = Device("ctc-%d" % random.getrandbits(32), A); X = _Clone(D)
    q = dev_req(D, A.pid); fog_dev(A, q)            # device's request accepted, its reply suppressed by the adversary
    b = unframe(q, 6); c, E = b[60:828], struct.unpack(">I", b[56:60])[0]; ek_F = D._st["ek"]
    qx = _forge_full(X, c, E, ek_F, lambda N, T: os.urandom(OWN_LEN))   # thief: stolen K_D, copied ciphertext, no KEM secret
    try: fog_dev(A, qx); return True
    except ForkDetected: return False
    except ValueError: return False
# (14j) fog impersonation on the fast path (rev. D). The fast-path reply is authenticated only under the step key, so a
# thief holding K_D^(t) can answer the device's fast request itself and move the device onto a step that the thief knows
# and that the fog also holds (after the thief's own fast authentication). Healing then happens at the device's next
# full-path contact: (a) the thief re-uses that step after the device's full first use -> alarm (first-use binding);
# (b) the thief keeps the device on its chain over several fast contacts, then the device runs its full step -> the
# thief is out. (c) Limitation, success expected: between two full steps the thief can be accepted again after a
# legitimate FAST contact (symmetric fast path).
def _xfast(X, F=None):
    F = F or A; X._pend = None; X._retry = None
    q = dev_fast_req(X); _, r = fog_fast(F, q); dev_fast_done(X, r)
def _forge_fast_reply(D):
    q = dev_fast_req(D); st = D._fst; NF = os.urandom(16); Ki = HKDF(st["K"], st["N"] + NF, b"LPQF-FA fast", 32)
    dev_fast_done(D, frame(11, NF + HMAC(Ki, b"FF", st["body"], NF)))
def _fast(D, F=None):
    F = F or A; q = dev_fast_req(D); _, r = fog_fast(F, q); dev_fast_done(D, r)
def a_mitm_full_first():
    D = Device("mf-%d" % random.getrandbits(32), A); _full(D); X = _Clone(D)
    _xfast(X); _forge_fast_reply(D); X = _Clone(D)       # thief accepted, then resynchronises the device by impersonating the fog
    _full(D)                                             # legitimate full-path contact (first use of the shared step)
    FORK["total"] += 1
    try: _full(_Clone(X)); return True                   # thief re-uses the shared step with its own encapsulation
    except ForkDetected: FORK["detected"] += 1; return False
def a_mitm_until_full():
    D = Device("mu-%d" % random.getrandbits(32), A); _full(D); X = _Clone(D)
    for _ in range(3):                                   # thief and device alternate on the fast chain
        _xfast(X); _forge_fast_reply(D); X = _Clone(D); _fast(D)
        X.K, X.t = ratchet(X.K), X.t + 1
    _full(D)                                             # the device's next full step
    for f in (lambda: _xfast(_Clone(X)), lambda: _full(_Clone(X))):
        try: f(); return True
        except (ForkDetected, ValueError, UnknownPseudonym): pass
    return False
def a_mitm_fast_contact():
    D = Device("mc-%d" % random.getrandbits(32), A); _full(D); X = _Clone(D)
    _xfast(X); _forge_fast_reply(D); _fast(D)           # thief accepted, resync, legitimate FAST contact
    X = _Clone(D)
    try: _xfast(X); return True                          # thief accepted again (limitation of the symmetric fast path)
    except (ForkDetected, ValueError): return False
# (14k) rev. D hardening found by the extended bounded check. (a) The identity challenge is consumed only by a valid
# answer: a thief that answers the device's challenge with junk first cannot make the device's proof fail silently.
# (b) Steps skipped by a look-ahead acceptance are recorded as used: a thief that still holds one is reported.
def a_burn_challenge():
    D = Device("bc-%d" % random.getrandbits(32), A); X = _Clone(D)
    for _ in range(H_HIST + 2): _full(X)                                   # thief beyond the history: device's pseudonym unknown
    q = dev_req(D, A.pid)
    try: fog_dev(A, q); return True
    except UnknownPseudonym as e:
        try: fog_idproof(A, dev_idproof(X, e.cookie, A.pid, D.pid()))      # thief answers the same challenge with a junk proof
        except (ValueError, ForkDetected): pass
        try: respond_unknown(D, A, e); return True                           # device's proof must still raise the alarm
        except ForkDetected: return False
def a_skip_lookahead():
    D = Device("sl-%d" % random.getrandbits(32), A); _full(D); X = _Clone(D)
    _xfast(X); _forge_fast_reply(D); _forge_fast_reply(D)                  # device pushed one step beyond the fog's current step
    _full(D)                                                               # accepted by look-ahead; the thief's step is skipped
    try: _full(X); return True
    except ForkDetected: return False
# (14l) rev. E: the possession tag is bound to the pseudonym, so a thief cannot transplant a withheld device request
# (nonce, timestamp, ciphertext and tag) onto another step that it holds (found by the Tamarin model).
def a_ct_transplant():
    D = Device("tp-%d" % random.getrandbits(32), A); _full(D); X = _Clone(D)
    _fast(D)                                                     # device moves on; the stolen step becomes the grace step
    q = dev_req(D, A.pid); b = unframe(q, 6)                     # device's full request, withheld by the adversary
    N, T = b[32:48], struct.unpack(">Q", b[48:56])[0]
    E = struct.unpack(">I", b[56:60])[0]; c, own = b[60:828], b[828:828 + OWN_LEN]
    P = X.pid(); body = P + X.home + N + u64(T) + u32(E) + c + own
    qx = frame(6, body, HMAC(dmac_key(X.K), b"D", A.pid, H(D._st["ek"]), body))
    try: fog_dev(A, qx); return True
    except (ValueError, ForkDetected): return False
# (15) pseudonym linkability: an eavesdropper links two sessions of the same device iff pseudonyms repeat
devL = Device("link", A)
def a_link():
    seen = set()
    for _ in range(20):
        q = dev_req(devL, A.pid); P = unframe(q, 6)[:16]
        if P in seen: return True
        seen.add(P); _, rep = fog_dev(A, q); dev_done(devL, rep)
    return False

attacks = [("Replay of M1 (inside window)", a_replay_in), ("Replay of M1 (after window)", a_replay_out),
           ("Fog impersonation of A (no dk_A)", a_imp_A), ("Impersonation of B with dk_A known (KCI)", a_imp_B_kci),
           ("MITM: random bit flip in M1", a_mod_m1), ("MITM: random bit flip in M2", a_mod_m2),
           ("KEM key substitution in M1", a_kem_sub), ("Ticket forgery", a_tk_forge), ("Replay of R1 / ticket reuse", a_r1_replay),
           ("Stolen ticket without K_res", a_tk_theft), ("Device impersonation (no K_D)", a_dev_imp), ("Rogue fog (no dk_F)", a_rogue_fog),
           ("Handover: leaked visiting-fog key reused at A or C", a_handover_leak),
           ("F2F forward secrecy (both static keys leaked)", a_f2f_fs), ("Device forward secrecy (dk_F + current K_D leaked)", a_dev_fs),
           ("Device forward secrecy (fog DB leaked one epoch later)", a_dev_fs_fog),
           ("Fast path: device impersonation (no K_D)", a_fast_imp), ("Fast path: replay", a_fast_replay),
           ("Post-compromise healing (stolen K_D, one full auth)", a_pcs),
           ("Active PCS: stolen K_D, adversary authenticates first (1 step)", a_active_pcs1),
           ("Active PCS: stolen K_D, adversary 3 steps ahead", a_active_pcs3),
           ("Active PCS: stolen K_D, adversary 12 steps ahead (> history)", a_active_pcs12),
           ("Active PCS: stolen K_D and extracted K_id, 12 steps ahead", a_active_pcs12_se),
           ("Forced quarantine after healing (stolen K_D, no K_id)", a_forced_quarantine),
           ("Forced quarantine after healing with secure-element answers stored during compromise", a_forced_quarantine_oracle),
           ("Active PCS: stolen K_D, device's next contact on the fast path", a_active_pcs_fast),
           ("Session linkage via pseudonym (20 sessions)", a_link),
           ("Replay of a recorded device request after the device moved on (inside window)", a_replay_moved_on_in),
           ("Replay of a recorded device request after the device moved on (after window)", a_replay_moved_on_out),
           ("Epoch-key exposure: epoch-e key leaked, device heals in epoch e+1", a_epoch_heal_next),
           ("Long-term fog key leaked, device heals under the epoch key", a_static_leak_heal),
           ("Forged epoch-key delivery without K_i", a_epoch_forged_delivery),
           ("Delayed delivery of a withheld request onto the grace step (device retransmitted)", a_delay_grace_retx),
           ("Delayed delivery of a withheld request onto the grace step (device sent a new request after the window)", a_delay_grace_new),
           ("Delayed delivery of a withheld request onto a used step (device retransmitted)", a_delay_used_retx),
           ("Delayed delivery of a withheld request onto a used step (device sent a new request after the window)", a_delay_used_new),
           ("Thief re-enters through the grace step after the device healed (retry binding)", a_reentry_after_heal),
           ("Thief copies the device's KEM ciphertext without the KEM secret (possession tag)", a_ct_copy),
           ("Thief impersonates the fog on the fast path, then re-uses the step after the device's full first use (first-use binding)", a_mitm_full_first),
           ("Thief impersonates the fog over 3 fast contacts, then the device runs a full step (thief must be out)", a_mitm_until_full),
           ("Thief answers the device's identity challenge with a junk proof first (challenge burning)", a_burn_challenge),
           ("Thief holds a step skipped by a look-ahead acceptance (skipped steps count as used)", a_skip_lookahead),
           ("Thief transplants a withheld device request onto another step it holds (tag bound to the pseudonym)", a_ct_transplant)]

# ---- LPQF-FA-E (epoch mode) attacks ----
for F_ in (A, B, C): rotate_epoch(F_, ta, 7)
for x in (A, B, C):
    for y in (A, B, C):
        if x is not y: join_epoch(x, y)
def e_replay():
    st, m1 = e_m1(A, B.pid); e_m2(B, m1); e_m2(B, m1); return True
def e_imp_A():
    E = Fog("Eve", ta); E.pid = A.pid; E.edir = dict(A.edir); E.edk = os.urandom(1632); E.nc = NonceCache()
    st, m1 = e_m1(E, B.pid); stB, m2 = e_m2(B, m1)
    try: _, m3 = e_m3(E, st, m2)
    except ValueError: m3 = frame(3, os.urandom(32))
    f2f_done(B, stB, m3); return True
def e_kci():
    st, m1 = e_m1(A, B.pid)
    E = Fog("Eve", ta); E.pid = B.pid; E.edir = dict(B.edir); E.edk = os.urandom(1632); E.epoch = B.epoch; E.nc = NonceCache()
    stE, m2 = e_m2(E, m1); e_m3(A, st, m2); return True          # adversary knows A's epoch key, lacks B's
def e_mod():
    st, m1 = e_m1(A, B.pid)
    if random.random() < 0.5: m1 = flip(m1)
    stB, m2 = e_m2(B, m1)
    if random.random() < 0.5 or m1 == m1: m2 = flip(m2)
    sA, m3 = e_m3(A, st, m2); f2f_done(B, stB, m3); return True
def e_stale_epoch():
    st, m1 = e_m1(A, B.pid); b = bytearray(unframe(m1, 8)); b[56:60] = struct.pack(">I", B.epoch - 1)
    e_m2(B, frame(8, bytes(b))); return True
def e_epoch_fs():
    """Session in epoch t; both fogs rotate and erase; the adversary then obtains every CURRENT key (epoch t+1)."""
    st, m1 = e_m1(A, B.pid); stB, m2 = e_m2(B, m1); sA, m3 = e_m3(A, st, m2); f2f_done(B, stB, m3)
    old = (A.epoch, A.edk, B.edk, A.eek, B.eek)
    rotate_epoch(A, ta, A.epoch + 1); rotate_epoch(B, ta, B.epoch + 1); join_epoch(A, B); join_epoch(B, A)
    b1 = unframe(m1, 8); b2 = unframe(m2, 9)
    th = H(kbind(old[3], old[4]), b1, b2[:16], b2[16:32], b2[32:40], b2[40:808])
    # sanity (positive control): with the erased OLD epoch keys the formula does recover the session key
    if HKDF(KEM512.decaps(old[2], b1[60:828]) + KEM512.decaps(old[1], b2[40:808]), th, b"LPQF-FA-E F2F", 96)[:32] != sA["Ks"]: SANITY["bad"] += 1
    ss_B = KEM512.decaps(B.edk, b1[60:828]); ss_A = KEM512.decaps(A.edk, b2[40:808])     # current keys only
    return HKDF(ss_B + ss_A, th, b"LPQF-FA-E F2F", 96)[:32] == sA["Ks"]
attacks += [("[E] Replay of M1", e_replay), ("[E] Fog impersonation of A (no epoch key)", e_imp_A),
            ("[E] Impersonation of B with A's epoch key (KCI)", e_kci), ("[E] MITM: bit flips in M1/M2", e_mod),
            ("[E] Stale-epoch downgrade", e_stale_epoch), ("[E] Forward secrecy after epoch rotation", e_epoch_fs)]
rows = []
for name, fn in attacks:
    n = (max(10, N_ATT // 10) if name.startswith("[E] Forward") else N_ATT) if name not in ("Handover: leaked visiting-fog key reused at A or C", "Session linkage via pseudonym (20 sessions)") else max(50, N_ATT // 20)
    succ = sum(attempt(fn) for _ in range(n))
    rows.append(dict(attack=name, attempts=n, successful=succ, detection_rate=100 * (n - succ) / n))
# false positives on legitimate runs
fp_f2f = sum(not attempt(lambda: f2f_full(A, B) is not None) for _ in range(N_ATT))
def legit_ra():
    s, _, _ = f2f_full(A, B)
    for _ in range(3):
        st, r1 = ra_r1(A, s); r2 = ra_r2(B, r1); ra_done(A, st, s, r2)
    return True
fp_ra = sum(not attempt(legit_ra) for _ in range(N_ATT // 4))
devOK = Device("ok", A)
def legit_dev():
    q = dev_req(devOK, A.pid); _, rep = fog_dev(A, q); dev_done(devOK, rep); return True
fp_dev = sum(not attempt(legit_dev) for _ in range(N_ATT))
devLR = Device("lossy", A)
def legit_lost_reply():
    """Honest device whose reply is lost (p=0.3) and which retries; must never be rejected or flagged as a fork."""
    q = dev_req(devLR, A.pid); _, rep = fog_dev(A, q)
    if random.random() < 0.3:                      # reply lost: device keeps K^(t) and retries
        if random.random() < 0.5:                  # (i) identical retransmission inside the window: answered from the reply cache
            q = dev_req(devLR, A.pid); _, rep = fog_dev(A, q)
        else:                                      # (ii) retransmissions also lost; after the window a new request (grace step)
            _CLOCK[0] += DT_MS + 1
            try: q = dev_req(devLR, A.pid); _, rep = fog_dev(A, q)
            finally: _CLOCK[0] -= DT_MS + 1
    dev_done(devLR, rep)
    if random.random() < 0.5:
        qf = dev_fast_req(devLR); _, rf = fog_fast(A, qf); dev_fast_done(devLR, rf)
    return True
fp_lost = sum(not attempt(legit_lost_reply) for _ in range(N_ATT))
def legit_many_lost():
    """Honest device whose full replies are lost 6 times in a row (more than the 4W suspect capacity); each retry re-sends
    the same ciphertext after the window. Must never be rejected or flagged, and no suspect entries may be created."""
    D = Device("ml-%d" % random.getrandbits(32), A); shift = 0
    try:
        for _ in range(6):
            q = dev_req(D, A.pid); fog_dev(A, q); _CLOCK[0] += DT_MS + 1; shift += DT_MS + 1
        q = dev_req(D, A.pid); _, rep = fog_dev(A, q); dev_done(D, rep)
        qf = dev_fast_req(D); _, rf = fog_fast(A, qf); dev_fast_done(D, rf)
        q = dev_req(D, A.pid); _, rep = fog_dev(A, q); dev_done(D, rep)
        return not A.devices[D.name].get("suspect")
    finally: _CLOCK[0] -= shift
def legit_lost_absence():
    """Two lost full replies (first use and its retry), then an absence of three epochs (the fog has erased the epoch key
    the ciphertext was made for); the retry with the same ciphertext must be accepted."""
    LF = Fog("LA-%d" % random.getrandbits(32), ta); D = Device("la-%d" % random.getrandbits(32), LF); shift = 0
    try:
        for i in range(3):
            q = dev_req(D, LF.pid); _, rep = fog_dev(LF, q); dev_done(D, rep)         # obtain an epoch key
        for _ in range(2):
            q = dev_req(D, LF.pid); fog_dev(LF, q); _CLOCK[0] += DT_MS + 1; shift += DT_MS + 1
        _CLOCK[0] += 3 * DEV_EPOCH_MS; shift += 3 * DEV_EPOCH_MS
        q = dev_req(D, LF.pid); _, rep = fog_dev(LF, q); dev_done(D, rep)
        q = dev_req(D, LF.pid); _, rep = fog_dev(LF, q); dev_done(D, rep)
        return D.name not in getattr(LF, "quarantine", set())
    finally: _CLOCK[0] -= shift
fp_many = sum(not attempt(legit_many_lost) + (not attempt(legit_lost_absence)) for _ in range(max(20, N_ATT // 10)))
n_ep = max(20, N_ATT // 10); fp_ep = sum(legit_epochs() for _ in range(n_ep))   # 13 authentications each, across epochs
rows += [dict(attack="Legitimate F2F handshakes (false rejections)", attempts=N_ATT, successful=fp_f2f, detection_rate=float("nan")),
         dict(attack="Legitimate ticket re-authentications x3 (false rejections)", attempts=N_ATT // 4, successful=fp_ra, detection_rate=float("nan")),
         dict(attack="Legitimate device authentications (false rejections)", attempts=N_ATT, successful=fp_dev, detection_rate=float("nan")),
         dict(attack="Legitimate device auth. with lost replies (false rejections / false fork alarms)", attempts=N_ATT, successful=fp_lost, detection_rate=float("nan")),
         dict(attack="Legitimate device with 6 consecutive lost full replies, or 2 lost then a 3-epoch absence (false rejections / alarms / suspect entries)", attempts=max(20, N_ATT // 10) + 1, successful=fp_many, detection_rate=float("nan")),
         dict(attack="Legitimate device across epoch changes and a 3-epoch absence (false rejections / alarms, 13 auths each)", attempts=n_ep, successful=fp_ep, detection_rate=float("nan"))]
print(f"Active PCS attempts: {FORK['total']}, fork detected in {FORK['detected']} (adversary locked out in all others)")
IDPROOF_US = _idproof_cost_us(60 if QUICK else 300)
print(f"Rejecting a forged identity proof (valid cookie) costs the fog {IDPROOF_US:.1f} us (median), independent of the number of devices")
def pcs_control():
    """Positive control: WITHOUT an intervening full authentication the stolen credential does derive the fast-path key."""
    stolen = devP.K
    qf = dev_fast_req(devP); Kf, repf = fog_fast(A, qf); dev_fast_done(devP, repf)
    b = unframe(qf, 10)[:-32]; NF = unframe(repf, 11)[:16]
    return HKDF(stolen, b[32:48] + NF, b"LPQF-FA fast", 32) == Kf
n_c = max(20, N_ATT // 10); ctl = sum(pcs_control() for _ in range(n_c))
rows.append(dict(attack="Control: stolen K_D without healing (success expected)", attempts=n_c, successful=ctl, detection_rate=float("nan")))
ctl_ep = sum(a_epoch_same_ctrl() for _ in range(n_c))
rows.append(dict(attack="Control: epoch key leaked and healing step in the same epoch (success expected)", attempts=n_c, successful=ctl_ep, detection_rate=float("nan")))
def reentry_control():
    global RETRY_BIND
    RETRY_BIND = False
    try: return a_reentry_after_heal()
    finally: RETRY_BIND = True
ctl_rb = sum(attempt(reentry_control) for _ in range(n_c))
def firstbind_control():
    global FIRST_BIND
    FIRST_BIND = False
    try: return a_mitm_full_first()
    finally: FIRST_BIND = True
ctl_fb = sum(attempt(firstbind_control) for _ in range(n_c))
lim_fast = sum(attempt(a_mitm_fast_contact) for _ in range(n_c))
rows.append(dict(attack="Control: fast-path fog impersonation + full contact with first-use binding disabled (rev. C rule; success expected)", attempts=n_c, successful=ctl_fb, detection_rate=float("nan")))
rows.append(dict(attack="Limitation: fast-path fog impersonation, thief accepted again after a legitimate FAST contact (success expected until the next full step)", attempts=n_c, successful=lim_fast, detection_rate=float("nan")))
rows.append(dict(attack="Control: thief re-entry after heal with retry binding disabled (rev. B rule; success expected)", attempts=n_c, successful=ctl_rb, detection_rate=float("nan")))
ATTACKS = pd.DataFrame(rows); ATTACKS.to_csv(os.path.join(TAB, "attack_results.csv"), index=False)
print(ATTACKS.to_string(index=False))
assert SANITY["bad"] == 0, "an attack recomputed keys with a wrong formula"
assert ATTACKS[ATTACKS.detection_rate.notna()]["successful"].sum() == 0 and fp_f2f == fp_ra == fp_dev == fp_lost == fp_ep == fp_many == 0 and ctl == n_c and ctl_ep == n_c and ctl_rb == n_c and ctl_fb == n_c and lim_fast == n_c
