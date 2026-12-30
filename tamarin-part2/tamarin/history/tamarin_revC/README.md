# Tamarin model of LPQF-FA revision C (retry binding)

* `lpqf_rb.spthy` - one device and its home fog, unbounded ratchet steps and sessions, Dolev-Yao network adversary.
  Retry binding: per-step KEM secret `sss(k)` (private function: one secret per step, the device re-sends the same
  ciphertext until it leaves the step), possession tag `mac(ss, <'own', n>)`, fog record `FogRec(dev, cur, grace, pb, hb)`
  with the bound first use (pb) and heal (hb); retries read persistent `!Bound` facts and are admitted by the
  restrictions `RetryFirstOK` / `RetryHealOK` exactly while the step is the grace step (avoids a self-loop on FogRec).
* `verify.sh < lemmas_rb.txt` proves every lemma in its own run with the listed goal-ranking oracle
  (`PATH=/opt/bin:$PATH`, Tamarin 1.10.0, Maude 3.4). Results: `verify_results_rb.txt` - all 36 lemmas verified,
  among them `no_false_alarm` (P3) and `heal_lock` (after the device heals a grace step, no request that the device did
  not produce is ever accepted on that step, even if the adversary holds the step key).
* `sequential`, `no_return`, `left_requests_ended` are device-sequencing lemmas stated without proof; two of them are
  verified in `lpqf_device_seq.spthy` from `single_thread` and `sequential`, which are proved by hand (Appendix B).
* `lpqf_rb_persist_attempt.spthy` - the strict persistence lemma `persist_strict`. It did NOT terminate (three
  oracles, 20-25 min each); persistence and missed detection rest on the hand proof and the bounded checker.
* Abstractions: fresh keys returned under authenticated encryption keyed by the step key; ML-KEM as public-key
  encryption; one device; epoch keys, bounded history and identical retransmissions not modelled; the pending KEM
  secret is not part of the compromised state; the honest device may also use the fast path between retries (a
  superset of the implementation, which forbids it).
