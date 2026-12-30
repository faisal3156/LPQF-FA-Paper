# Tamarin model of LPQF-FA revision D (retry binding + first-use binding)

* `lpqf_rd.spthy`: one device and its home fog, unbounded steps and sessions, Dolev-Yao network adversary that may also
  forge fast-path replies to the device when it holds the step key (fog impersonation).
  - Per-step KEM secret `sss(k)` (private function); possession tag `mac(ss, <'own', n>)`.
  - Fog record `FogRec(dev, cur, grace, pb, hb)`: a heal is admitted only after a fast first use (pb = 'none');
    after a full first use any other ciphertext (`Fog_alarm_first`) and any fast request (`Fog_alarm_fastgrace`)
    raise the alarm; retries read persistent `!Bound` facts under the restrictions `RetryFirstOK`/`RetryHealOK`.
  - After a full request the device retries only on the full path (`DevRetry`).
* `verify.sh < lemmas_rd.txt` (Tamarin 1.10.0, Maude 3.4): all 41 lemmas verified (`verify_results_rd.txt`),
  among them `no_false_alarm` (P3; covers all five alarm rules) and `heal_lock`.
* Hand-proved, stated without proof: `sequential`, `no_return`, `left_requests_ended`, `fast_not_after_full`.
  `lpqf_device_seq_rd.spthy` verifies `no_return`, `left_requests_ended` and `fast_not_after_full` from
  `single_thread` and `sequential`, which are proved by hand (Appendix B) - `devseq_results_rd.txt`.
* `lpqf_rd_persist_attempt.spthy`: decomposition of strict persistence (P1, w.r.t. a full-path contact) into
  `fog_single_thread` (hand), `prov`, `corrupt_time` (both verified), `clean_keys`, `no_thief_after_full` and
  `first_lock`. `clean_keys` exhausted memory/time and `first_lock` did not terminate (5-25 min each); P1 and P2
  are therefore NOT claimed as Tamarin results; they rest on the hand proof and the bounded checker (checker6/).
* While building this model we found the fast-path fog-impersonation attack (rev. C), which led to rev. D.
