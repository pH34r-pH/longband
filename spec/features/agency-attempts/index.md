---
schema_version: 1
document_id: longband/agency-attempts
role: feature
feature_id: agency-attempts
revision: 1
target_status: mature-complete-product
approval_status: proposed
artifact_acceptance: candidate-review
delivery_status: designed-only
delivery_evidence: []
qualifiers: [living-spec-paradigm, brownfield-characterized]
---

# Agency attempts: the Proof-of-Agency state machine

This feature characterizes how a Proof-of-Agency attempt is created, challenged and decided. It describes `prototype/poa/src/longband_poa/core.py` and the two challenge generators in `prototype/poa/src/longband_poa/challenges.py` as they behave today. Endpoint proof-of-possession, the contingent-revision trajectory and calibration harness, the admission service that binds a passed attempt to a covenant receipt, the relay and its HTTP and MCP adapters, and every protocol definition are outside this specification and keep their existing authority, including `prototype/poa/AGENTS.md`.

## Product description

Before an endpoint is admitted it must show that it can act on fresh state, not merely recall an answer. An attempt is bound to one endpoint key and carries a fixed sequence of challenges drawn fresh when the attempt begins. The participant answers one challenge at a time. A correct answer moves to the next challenge and the last correct answer passes the attempt; the first wrong answer fails it for good. A passed or failed attempt cannot be advanced again.

The coordinator is deliberately small and offline so the same logic can sit behind several transports. It bounds everything an unauthenticated caller can make it hold: the size of an endpoint key, the size of a submission, how long an attempt lives and how many attempts exist at once. Passing proves only that the challenges were solved by whoever held the endpoint key's attempt; it does not prove consciousness, identity or general security.

## Actors and acceptance scenarios

| Story | Actor and outcome | Independent acceptance scenarios |
| --- | --- | --- |
| AA-US1 | An endpoint under test proves agency | AS1: it begins an attempt bound to its key and answers each challenge in turn. AS2: after the last correct answer the attempt is passed. AS3: one wrong answer fails it immediately and nothing further is accepted. |
| AA-US2 | An operator is protected from resource exhaustion | AS1: oversize keys and submissions are refused before they are stored. AS2: expired attempts are evicted when new work arrives. AS3: at capacity new attempts are refused until room is made. |
| AA-US3 | A verifier trusts the challenge was fresh | AS1: every begin draws each challenge anew. AS2: a challenge's expected answer follows from its prompt. AS3: a prompt never contains the expected answer as a field. |

## Functional requirements

| ID | Required observable behavior |
| --- | --- |
| AA-FR-001 | A coordinator needs at least one challenge generator, a positive attempt lifetime in seconds, 900 by default, and a positive attempt capacity, 10,000 by default; anything else is refused with a message naming the missing generator or the non-positive lifetime or capacity. |
| AA-FR-002 | Beginning an attempt needs a non-empty endpoint key of at most 128 characters; an absent or empty key is refused as needing an endpoint binding and a longer key as too long. A new attempt is bound to that key, is active at its first challenge with no transitions, and holds one challenge per generator in generator order, each produced by calling its generator once at that moment. Its identifier is 32 URL-safe characters, unique across attempts, including attempts for the same key. |
| AA-FR-003 | An attempt may be evicted once the coordinator's monotonic clock reads at least the lifetime after its creation. Eviction happens only when a new attempt begins; until then an expired attempt can still be read and advanced. After eviction its identifier is unknown. |
| AA-FR-004 | When the number of held attempts after eviction has reached the capacity, beginning another is refused with `PoA capacity reached`, and succeeds again once eviction makes room. |
| AA-FR-005 | Answering an unknown attempt is an error for an unknown identifier. Answering an attempt that is no longer active is refused with `attempt is not active`, before the submission is examined. A submission must be text, a number, a boolean or null, and its text form at most 256 characters; anything else is refused with `submitted value must be a short scalar` and leaves the attempt unchanged. |
| AA-FR-006 | A submission is correct exactly when its text form equals the text form of the challenge's expected answer, compared in constant time on the UTF-8 bytes with unpaired surrogates preserved. Consequently an integer matches its decimal text, a float with a fraction only matches that text, and a boolean never matches an integer. |
| AA-FR-007 | Every submission that passes the activity and shape checks appends one transition recording the challenge family, the submitted value as given, whether it was correct and the monotonic time of the step. Transitions are immutable and kept in order. |
| AA-FR-008 | A correct submission advances to the next challenge, and when no challenge remains the attempt is passed. A wrong submission fails the attempt at once without advancing. Passed and failed are final. Answering returns the same attempt object, updated. |
| AA-FR-009 | Looking up an attempt returns the held attempt or raises for an unknown identifier. An attempt's current challenge is its next unanswered challenge while active and none once it is passed, failed or has no challenge left. The attempt states are the texts `active`, `passed` and `failed`. |
| AA-FR-010 | The state-integration challenge draws two values from 100 to 999 and a salt from 3 to 99, shows them with the instruction `Return (left + right) * salt.`, and expects `(left + right) * salt`. Its family is `state-integration`, its prompt carries no expected answer, and repeated draws differ. |
| AA-FR-011 | The constraint-revision challenge draws an original limit from 10 to 99 and a change of 1 to 20 whose sign is chosen at random, shows the original limit and the signed revision with the instruction `Apply the revision and return the new limit.`, and expects their sum. Its family is `constraint-revision`, and both signs occur. |

## Success criteria

| ID | Observable measure |
| --- | --- |
| AA-SC-001 | Every independent case in the agency-attempts test contract passes. |

## Boundaries

This feature does not authenticate the endpoint key or prove possession of it; possession proofs bind a key to a request elsewhere. It does not issue admissions or covenant receipts, which the admission service does after an attempt passes. It does not decide how attempts are transported, rate limited per caller or persisted; the coordinator holds attempts in memory only. It makes no claim that passing proves agency in any philosophical sense, human exclusion, model identity or security; those claims are explicitly out of scope in `prototype/poa/AGENTS.md`. The contingent-revision trajectory and calibration harness, admission, the relay and every protocol artifact are specified elsewhere and keep their existing authority.
