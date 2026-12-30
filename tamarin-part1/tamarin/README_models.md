# Tamarin models of LPQF-FA revision E

Tamarin 1.10.0 with Maude 3.4. Each lemma is proved in its own run with the goal-ranking oracle listed next to it:
`cd main && ./verify.sh < lemmas_re.txt` (main model) and `cd persistence && ./verify.sh < lemmas_p1.txt` (persistence model).

## Main model: `lpqf_re.spthy`, 41/41 lemmas verified (`verify_results_re.txt`)

One device and its home fog; unbounded ratchet steps and sessions; Dolev-Yao network adversary. Once the adversary holds
the step key, it may also forge fast-path replies (fog impersonation).

Features modelled:
- retry binding: per-step KEM secret `sss(k)` (private function), and the possession tag
  `mac(ss, <'own', pseudonym, n>)`, which is bound to the pseudonym (rev. E);
- first-use binding: a heal is admitted only after a fast first use; on a step first used on the full path, any
  other ciphertext and any fast request raise the alarm;
- all five alarm rules;
- the device's give-up after the window, and its full-path-only retries.

Results:
- `no_false_alarm` (P3): a device that is never compromised is never quarantined.
- `heal_lock`: after the device heals a grace step, nobody else is accepted on it.

## Persistence model: `persistence/lpqf_re_p1.spthy`, 22/22 lemmas verified (`persistence/verify_results_p1.txt`)

The same rules as the main model, with two instrumentation changes:
- **Alarm rules removed.** They only stop the fog, so every acceptance property proved without them also holds with
  them (removing them only adds traces).
- **Ghost epochs.** Each full-path acceptance of the legitimate device starts a fresh epoch (`CleanAt`), and fast steps
  carry the epoch on. The full-path rules are split by a restriction into the device's ciphertexts (`DevAcc`) and all
  others (`AdvAcc`). The split only labels traces.

Main results:
- `persist_after_contact` (P1, strict persistence w.r.t. a full-path contact): after a full-path acceptance of the
  legitimate device, the fog never accepts a request whose MAC the device did not produce, unless the device is
  compromised again afterwards. This covers the current-step, heal and both retry paths.
- `keys_after` and `grace_after`: every current key, and every healable grace key, of a record the fog consumes after
  that contact stays unknown to the adversary.
- `no_thief_clean` and `clean_cur`: the same results, stated along the record chain (epoch-based).
- `retry_first_blocked`, `retry_heal_blocked` and `retry_blocked`: a secret the adversary bound before the contact can
  no longer be retried after it.

## Lemmas proved by hand (stated without proof)

- Fog single-threadedness: `fog_single_thread` and `fog_single_thread2`. The fog holds one record at a time:
  `Register` produces one, and every fog rule consumes one and produces at most one. Tamarin does not count linear
  facts, so these are proved by hand.
- Device sequencing, used by the main model: `sequential`, `no_return`, `left_requests_ended` and
  `fast_not_after_full`. Of these, `no_return`, `left_requests_ended` and `fast_not_after_full` are verified in
  `lpqf_device_seq_rd.spthy` (`devseq_results_rd.txt`) from `single_thread` and `sequential`, which are proved by
  hand (Appendix B of the paper).

## Not covered: missed detection (P2) beyond the model

In the model the fog processes a request only by accepting it or by raising the alarm. With P1, every request of the
adversary after a full-path contact that reaches a step the fog knows (used, suspect, grace or current) therefore
raises the alarm.

The silent rejections of the implementation lie outside the model's unbounded sets, and are covered by the bounded
checker:
- requests beyond the history H;
- requests beyond the 4W suspect entries (`Evict`);
- fast requests on a grace step whose heal is pending.

## Found while building these models

- Rev. C: fog impersonation on the fast path, which led to first-use binding (rev. D).
- Rev. D: transplanting a withheld device request onto another step, which led to the pseudonym-bound tag (rev. E).

Earlier models (revisions B, C and D) are in `../tamarin_history/`.
