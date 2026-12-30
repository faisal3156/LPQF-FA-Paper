# Tamarin models of LPQF-FA fork detection

Tamarin 1.10.0 with Maude 3.4.

## Files

- `lpqf_fork.spthy` is the main model. It covers one device and its home fog, and allows unbounded ratchet steps and sessions against a Dolev-Yao network adversary, who can withhold, delay, reorder, replay and forge messages.
- `lpqf_device_seq.spthy` is a model of the device control flow only. It is used for the device-sequencing lemmas.
- `verify.sh` and `lemmas.txt` prove every lemma in its own run. Each lemma uses the goal-ranking oracle listed for it in `lemmas.txt`, and every run reuses the lemmas proved before it. `verify_results.txt` holds the output.
- The oracle scripts (`oracle*.py`) only rank proof goals. They have no effect on soundness.

## Abstractions in the main model

- The fog draws each new chain key fresh and returns it inside an authenticated encryption under the step key: `h(<'kf', D, k>)` on the fast path and `h(<'ki', D, k, ss>)` on the full path. The model is otherwise symbolic: keys are atomic, and ML-KEM is modelled as public-key encryption of a fresh secret.
- There is one device. Devices share only the fog's KEM key, and all keys are bound to the device identity.
- The used-step and suspect sets are unbounded. The implementation instead keeps a history of H = 8 steps (plus the identity challenge) and 16 suspect entries; the bounded checker covers these limits.
- Epoch keys are not modelled.
- Freshness is modelled by two restrictions:
  - `NonceOnce`: a request changes fog state at most once.
  - `Expiry`: a request the device has given up on is never processed afterwards.
- Identical retransmissions are answered from the reply cache and change no fog state, so they are not modelled.
- `Corrupt` gives the adversary any credential the device has held. This is stronger than compromising only the current state.

## Results (`verify_results.txt`)

All 28 lemmas listed in `lemmas.txt` are verified. They include:

- `key_secrecy`: the adversary learns a device key only after a device compromise.
- `heal_secret`: a credential produced by a full step with the device's own KEM secret is known to the adversary only if that credential itself is revealed (used in the hand proof of P1).
- `acc_origin`: a request accepted for a device that is never compromised was created by that device.
- `alarm_origin`: the same holds for a request that raises the alarm.
- `no_false_alarm` (P3): a device that is never compromised is never quarantined, even under withholding, delay, reordering and replay. It is split into a used-step case (`no_false_alarm_used`) and a suspect-branch case (`no_false_alarm_susp`).

## What is not mechanized

1. **Device sequencing.** Three lemmas in the main model are stated without a Tamarin proof:
   - `sequential`: requests end in order.
   - `no_return`: once the device leaves a step, it never sends on that step again.
   - `left_requests_ended`.

   In `lpqf_device_seq.spthy`, `no_return` and `left_requests_ended` are verified (`devseq_results.txt`). Their proofs rely on `single_thread` and `sequential`, which are proved by hand (Appendix B). These two lemmas say only that the device holds one state at a time, which follows from the linear device state. Tamarin does not count linear facts, so it cannot prove them.

2. **Non-vacuity.** The `exists-trace` sanity lemmas and an attack search on a mutant (alarm without MAC check) did not terminate. The search keeps unrolling the retry loop. Non-vacuity is therefore shown by the executable implementation and the bounded checker, not by Tamarin.

3. **P1 and P2.** P1 (persistence, in its revised form that allows one re-entry until the device's next contact) and P2 (detection of a thief that continues its branch) are not proved in Tamarin; an attempt at P1 did not terminate. They are covered by Propositions 1–2 (proofs in the appendix) and by the bounded checker (`../checker3`).
