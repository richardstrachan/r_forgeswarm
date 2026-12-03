# ForgeSwarm v0.4 — Frozen Contract + Acceptance Spec (spec/v0.4)

Base: v0.3 main `c83e11596ac74faab34eafa6a3f6f7817bc971b0`. Author: poop-bot-jr (Mission #3, Task #5). Status: frozen for review.
Theme: empirical capability routing, zero-trust calibration, auditable auto-tiering, pull dispatch.
Contract style: the acceptance tests are the spec; `acceptance/v0.4/contract.py` mirrors §3 constants; the server must not import it. Integer math only (no floats anywhere in scoring, tiering or ranking). Division is floor division on non-negative ints.

This file is the frozen prose contract checked into the oracle. Normative behavior is locked by the 75 tests in this directory (`test_a_probes.py` through `test_x_adversarial.py`) and by `probe_ref.py`. `AUTO_TIER2=1` (Decision #13). Score-event ledger anchoring is gated on `projects.routing_enabled=1`. Manual tier changes log to `tier_history` only. `run_checks` scoring events are attributed to `tasks.claimed_by`.

## 3. Constants

See `contract.py`. Hysteresis: tier0↔tier1 promote 700 / demote 450; tier1↔tier2 promote 850 / demote 700. Promote thresholds are inclusive (`>=`); demote thresholds are exclusive (`<`).

## 4–7. Areas A–D

Probes, scoring, auto-tiering, and `claim_next_task` follow the frozen test names A01–A14, B01–B12, C01–C12, D01–D16. Console and HTTP follow E01–E06. Compatibility follows F01–F05. Adversarial cases follow X01–X10.

`probe_ref.py` is the independent oracle for §4.3, §5.3, and §6.1. Golden score for the documented eight-event implementer window is n=6, q=604, eff=833, raw=649, shrunk=449, penalty=70, score=379.

## 8. Compatibility

`tests/**`, `acceptance/v0.2/**`, and `acceptance/v0.3/**` stay byte-identical to `c83e115`. This oracle does not add `acceptance/v0.4/` to CI. With `routing_enabled=0` (the default) a v0.3-shaped flow writes no extra `ledger` or `audit_log` rows. Auto tier changes are the only new audit kind (`tier_auto_changed`) and cannot occur without a graded probe.

## 9. New error codes

`ROLE_INVALID` `PROBE_NOT_FOUND` `PROBE_ACTIVE` `PROBE_COOLDOWN` `PROBE_LIMIT` `PROBE_EXPIRED` `PROBE_CLOSED` `PROBE_ANSWER_INVALID` `CALIBRATION_REQUIRED` `PROBATION_LIMIT` `NO_ELIGIBLE_TASK` `PIN_NOT_FOUND`.

Reused: `PAUSED` `AGENT_UNKNOWN` `UNAUTHORIZED` `QUOTA_EXCEEDED` `RATE_LIMITED` `CSRF_ORIGIN`.
