---
artifact: implementation-plan
revision: 1
acceptance: candidate-review
---

# Agency attempts implementation plan

This plan owns the technical choices for the Proof-of-Agency attempt state machine and its two challenge generators. Behavior and acceptance live in the feature specification; requirements are referenced by ID. `prototype/poa/AGENTS.md` and `docs/repository-map.md` stay the authority for the invariants and the boundaries around this module.

## Implementation targets and direct path

**Components and consumers.** `prototype/poa/src/longband_poa/core.py` implements AA-FR-001 through AA-FR-009 as one dependency-free Python module and `prototype/poa/src/longband_poa/challenges.py` implements AA-FR-010 and AA-FR-011. The real consumers are the relay's HTTP adapter, `prototype/relay/src/longband_relay/http.py`, which builds a single coordinator from the two generators and calls `begin` and `step`; the MCP adapter in `prototype/relay/src/longband_relay/mcp.py`, which does the same for tool calls; the admission service in `prototype/poa/src/longband_poa/admission.py`, which reads a passed attempt's endpoint key; and the existing tests under `prototype/poa/tests`.

**Current and target implementation.** The implementation is Python 3.12 using only `dataclasses`, `enum`, `secrets`, `time` and `typing`. This is the accepted implementation decision; no port is planned.

**Reuse.** `secrets.token_urlsafe` produces attempt identifiers, `secrets.randbelow` and `secrets.randbits` draw challenge values, `secrets.compare_digest` compares answers in constant time, and `time.monotonic_ns` measures lifetimes and step times.

**Direct path and state.** The coordinator keeps one dictionary from identifier to attempt. Beginning an attempt checks the key, evicts expired attempts, checks capacity, calls each generator and stores the new attempt. Answering looks the attempt up, checks it is active, checks the submission shape, compares text forms in constant time, appends a transition and then advances or fails the attempt. Looking up returns the stored object. There is no lock, no persistence and no clock other than `time.monotonic_ns`.

**Layer dispositions.**

| Layer | Disposition | Duty |
| --- | --- | --- |
| Attempt state machine | Retain | Construction, begin, step, status and the attempt model (AA-FR-001 to AA-FR-009). |
| Challenge generators | Retain | The two fresh-value challenges (AA-FR-010, AA-FR-011). |
| Trajectory and calibration harness | Preserve as an external boundary | Specified by `prototype/poa/AGENTS.md` and `test_trajectory.py` and `test_calibration.py`. |
| Possession, admission, relay and protocol | Preserve as an external boundary | Specified by their own maps, protocol documents and tests. |

**Objective and preserved acceptance.** Preserve every requirement. A relaxed bound, an answer comparison that is not constant time, a way to advance a finished attempt or an expected answer exposed in a prompt is never acceptable; any doubt fails closed.

**Unresolved decisions and local discretion.** Local discretion covers helper names and the order of the independent checks inside `begin`, which only changes which of several simultaneous errors is reported. Four observations are left to the owner and are recorded rather than changed. Expiry is enforced only when a new attempt begins, so an expired attempt can still be read and answered until then. Answers are compared by text form, so the text `7` and the number `7` are equivalent, which matches the transport that carries every answer as text but also accepts a numeric or boolean value for a text challenge. The capacity bound is global, so one caller can fill it. The coordinator is not thread-safe, so an adapter that calls it from several threads needs its own lock.

## Public interface

Other code relies on these names and formats.

- **Classes and functions.** `Coordinator(generators, attempt_ttl_seconds=900, max_attempts=10000)` with `begin(endpoint_key) -> Attempt`, `step(attempt_id, submitted) -> Attempt` and `status(attempt_id) -> Attempt`; the data classes `Challenge(family, prompt, expected)`, `Transition(family, submitted, accepted, monotonic_ns)` and `Attempt(attempt_id, endpoint_key, challenges, index, transitions, status, created_ns)` with the `current` property; the `AttemptStatus` enumeration with the values `active`, `passed` and `failed`; the `ChallengeGenerator` protocol with `generate() -> Challenge`; and the generators `StateIntegration` and `ConstraintRevision`.
- **Constants.** `MAX_ENDPOINT_KEY_CHARS` is 128, `MAX_SUBMITTED_CHARS` is 256, `DEFAULT_ATTEMPT_TTL_SECONDS` is 900 and `DEFAULT_MAX_ATTEMPTS` is 10,000. The adapters import the two size limits to validate requests before they reach the coordinator.
- **Error text.** `ValueError` messages `at least one challenge generator is required`, `attempt lifetime and capacity must be positive`, `endpoint key binding is required`, `endpoint key is too long`, `PoA capacity reached`, `attempt is not active` and `submitted value must be a short scalar`, and `KeyError` for an unknown attempt identifier. Adapters translate these into transport errors.
- **Change gate.** The `poa` job of `.github/workflows/python-alpha.yml` runs the PoA suite, which includes the specification cases, and a step in the same job checks the specification layout and onboarding record.

## Prior-art decisions

A small state machine with fresh per-attempt challenges, bounded inputs and constant-time comparison is the standard shape for a challenge-response gate, and keeping it transport-independent lets one coordinator serve several adapters. No code is copied.
