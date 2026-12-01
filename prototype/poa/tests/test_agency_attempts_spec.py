"""Independent cases for build/agency-attempts/tests.md (AA-001..AA-011).

The cases state the specified behavior of the Proof-of-Agency attempt state machine and
its two challenge generators, using fixed fixtures and a controlled clock.
"""
import re

import pytest

from longband_poa import challenges, core
from longband_poa.challenges import ConstraintRevision, StateIntegration
from longband_poa.core import (
    DEFAULT_ATTEMPT_TTL_SECONDS,
    DEFAULT_MAX_ATTEMPTS,
    MAX_ENDPOINT_KEY_CHARS,
    MAX_SUBMITTED_CHARS,
    Attempt,
    AttemptStatus,
    Challenge,
    Coordinator,
    Transition,
)

SECOND = 1_000_000_000


class Fixed:
    def __init__(self, family="fixed", expected=7):
        self.family, self.expected, self.calls = family, expected, 0

    def generate(self):
        self.calls += 1
        return Challenge(family=self.family, prompt={"call": self.calls}, expected=self.expected)


class Clock:
    def __init__(self, monkeypatch, start=0):
        self.now = start
        monkeypatch.setattr(core.time, "monotonic_ns", lambda: self.now)


def test_aa_001_construction_needs_generators_and_positive_limits():
    with pytest.raises(ValueError, match="at least one challenge generator is required"):
        Coordinator([])
    for ttl, capacity in ((0, 1), (-1, 1), (1, 0), (1, -5), (0, 0)):
        with pytest.raises(ValueError, match="attempt lifetime and capacity must be positive"):
            Coordinator([Fixed()], attempt_ttl_seconds=ttl, max_attempts=capacity)
    assert (DEFAULT_ATTEMPT_TTL_SECONDS, DEFAULT_MAX_ATTEMPTS) == (900, 10_000)
    coordinator = Coordinator([Fixed()])
    assert coordinator.begin("ed25519:default").status is AttemptStatus.ACTIVE


def test_aa_002_begin_binds_an_endpoint_and_draws_each_challenge_fresh():
    first, second = Fixed("one", 1), Fixed("two", 2)
    coordinator = Coordinator([first, second])
    for bad in ("", None):
        with pytest.raises(ValueError, match="endpoint key binding is required"):
            coordinator.begin(bad)
    with pytest.raises(ValueError, match="endpoint key is too long"):
        coordinator.begin("e" * (MAX_ENDPOINT_KEY_CHARS + 1))
    assert (first.calls, second.calls) == (0, 0)
    attempt = coordinator.begin("e" * MAX_ENDPOINT_KEY_CHARS)
    assert (first.calls, second.calls) == (1, 1)
    assert attempt.endpoint_key == "e" * MAX_ENDPOINT_KEY_CHARS
    assert [challenge.family for challenge in attempt.challenges] == ["one", "two"]
    assert (attempt.index, attempt.transitions, attempt.status) == (0, [], AttemptStatus.ACTIVE)
    other = coordinator.begin("ed25519:other")
    assert (first.calls, second.calls) == (2, 2)
    assert other.challenges[0].prompt == {"call": 2}
    ids = {coordinator.begin(f"ed25519:{index}").attempt_id for index in range(40)} | {attempt.attempt_id, other.attempt_id}
    assert len(ids) == 42
    assert all(re.fullmatch(r"[A-Za-z0-9_-]{32}", identifier) for identifier in ids)
    assert coordinator.begin("ed25519:same").attempt_id != coordinator.begin("ed25519:same").attempt_id


def test_aa_003_attempts_live_for_the_lifetime_and_are_evicted_by_the_next_begin(monkeypatch):
    clock = Clock(monkeypatch)
    coordinator = Coordinator([Fixed()], attempt_ttl_seconds=10)
    old = coordinator.begin("ed25519:old")
    clock.now = 5 * SECOND
    young = coordinator.begin("ed25519:young")
    clock.now = 10 * SECOND - 1
    coordinator.begin("ed25519:probe")
    assert coordinator.status(old.attempt_id) is old
    clock.now = 10 * SECOND
    assert coordinator.status(old.attempt_id) is old
    assert coordinator.step(old.attempt_id, 7).status is AttemptStatus.PASSED
    coordinator.begin("ed25519:trigger")
    with pytest.raises(KeyError):
        coordinator.status(old.attempt_id)
    assert coordinator.status(young.attempt_id) is young
    clock.now = 15 * SECOND
    coordinator.begin("ed25519:later")
    with pytest.raises(KeyError):
        coordinator.status(young.attempt_id)


def test_aa_004_capacity_fails_closed_and_recovers_as_attempts_expire(monkeypatch):
    clock = Clock(monkeypatch)
    coordinator = Coordinator([Fixed()], attempt_ttl_seconds=10, max_attempts=2)
    first = coordinator.begin("ed25519:a")
    clock.now = 4 * SECOND
    coordinator.begin("ed25519:a")
    with pytest.raises(ValueError, match="PoA capacity reached"):
        coordinator.begin("ed25519:b")
    clock.now = 10 * SECOND
    coordinator.begin("ed25519:b")
    with pytest.raises(KeyError):
        coordinator.status(first.attempt_id)
    with pytest.raises(ValueError, match="PoA capacity reached"):
        coordinator.begin("ed25519:c")
    clock.now = 14 * SECOND
    coordinator.begin("ed25519:c")


def test_aa_005_step_rejects_unknown_inactive_and_non_scalar_submissions():
    coordinator = Coordinator([Fixed(expected=7), Fixed(expected=8)])
    with pytest.raises(KeyError):
        coordinator.step("missing", 7)
    attempt = coordinator.begin("ed25519:x")
    for bad in ([1], {"a": 1}, b"bytes", object(), ("t",), "x" * (MAX_SUBMITTED_CHARS + 1)):
        with pytest.raises(ValueError, match="submitted value must be a short scalar"):
            coordinator.step(attempt.attempt_id, bad)
    assert attempt.transitions == [] and attempt.index == 0 and attempt.status is AttemptStatus.ACTIVE
    for fine in (None, True, 1.5, "x" * MAX_SUBMITTED_CHARS):
        probe = coordinator.begin("ed25519:y")
        coordinator.step(probe.attempt_id, fine)
        assert len(probe.transitions) == 1
    finished = coordinator.begin("ed25519:z")
    coordinator.step(finished.attempt_id, "wrong")
    for submitted in (7, [1], "x" * 1000):
        with pytest.raises(ValueError, match="attempt is not active"):
            coordinator.step(finished.attempt_id, submitted)
    assert len(finished.transitions) == 1


@pytest.mark.parametrize(("expected", "submitted", "accepted"), [
    (7, 7, True), (7, "7", True), (7, 7.0, False), (7, True, False), (1, True, False), (True, True, True), (True, "True", True),
    ("abc", "abc", True), ("abc", "ABC", False), (None, None, True), (None, "None", True), (3.5, "3.5", True), (-4, "-4", True),
    (-4, 4, False), ("snow \N{SNOWMAN}", "snow \N{SNOWMAN}", True), ("lone \ud800", "lone \ud800", True),
])
def test_aa_006_a_submission_is_accepted_when_its_text_equals_the_expected_text(expected, submitted, accepted):
    coordinator = Coordinator([Fixed(expected=expected)])
    attempt = coordinator.begin("ed25519:text")
    result = coordinator.step(attempt.attempt_id, submitted)
    assert result.transitions[0].accepted is accepted
    assert result.status is (AttemptStatus.PASSED if accepted else AttemptStatus.FAILED)


def test_aa_007_every_step_records_one_transition_in_order(monkeypatch):
    clock = Clock(monkeypatch)
    coordinator = Coordinator([Fixed("alpha", 1), Fixed("beta", 2), Fixed("gamma", 3)])
    attempt = coordinator.begin("ed25519:log")
    clock.now = 11
    coordinator.step(attempt.attempt_id, "1")
    clock.now = 25
    coordinator.step(attempt.attempt_id, 2)
    clock.now = 40
    coordinator.step(attempt.attempt_id, "nope")
    assert attempt.transitions == [
        Transition(family="alpha", submitted="1", accepted=True, monotonic_ns=11),
        Transition(family="beta", submitted=2, accepted=True, monotonic_ns=25),
        Transition(family="gamma", submitted="nope", accepted=False, monotonic_ns=40)]
    with pytest.raises(AttributeError):
        attempt.transitions[0].accepted = False


def test_aa_008_correct_steps_advance_and_the_first_wrong_step_ends_the_attempt():
    coordinator = Coordinator([Fixed("a", 1), Fixed("b", 2), Fixed("c", 3)])
    attempt = coordinator.begin("ed25519:walk")
    assert coordinator.step(attempt.attempt_id, 1) is attempt
    assert (attempt.index, attempt.status) == (1, AttemptStatus.ACTIVE)
    coordinator.step(attempt.attempt_id, 2)
    assert (attempt.index, attempt.status) == (2, AttemptStatus.ACTIVE)
    coordinator.step(attempt.attempt_id, 3)
    assert (attempt.index, attempt.status, attempt.current) == (3, AttemptStatus.PASSED, None)
    with pytest.raises(ValueError, match="attempt is not active"):
        coordinator.step(attempt.attempt_id, 3)
    failing = coordinator.begin("ed25519:fail")
    coordinator.step(failing.attempt_id, 1)
    coordinator.step(failing.attempt_id, 99)
    assert (failing.index, failing.status, failing.current) == (1, AttemptStatus.FAILED, None)
    assert [transition.accepted for transition in failing.transitions] == [True, False]
    with pytest.raises(ValueError, match="attempt is not active"):
        coordinator.step(failing.attempt_id, 2)
    assert failing.status is AttemptStatus.FAILED and len(failing.transitions) == 2


def test_aa_009_status_and_current_report_the_live_attempt():
    coordinator = Coordinator([Fixed("a", 1), Fixed("b", 2)])
    attempt = coordinator.begin("ed25519:look")
    assert coordinator.status(attempt.attempt_id) is attempt
    assert attempt.current is attempt.challenges[0]
    coordinator.step(attempt.attempt_id, 1)
    assert attempt.current is attempt.challenges[1]
    with pytest.raises(KeyError):
        coordinator.status("unknown")
    detached = Attempt(attempt_id="d", endpoint_key="k", challenges=[], status=AttemptStatus.ACTIVE)
    assert detached.current is None
    assert (AttemptStatus.ACTIVE.value, AttemptStatus.PASSED.value, AttemptStatus.FAILED.value) == ("active", "passed", "failed")


def test_aa_010_state_integration_combines_fresh_values(monkeypatch):
    for left, right, salt in ((100, 100, 3), (999, 999, 99), (123, 456, 7)):
        values = iter((left - 100, right - 100, salt - 3))
        monkeypatch.setattr(challenges.secrets, "randbelow", lambda _bound, values=values: next(values))
        challenge = StateIntegration().generate()
        assert challenge.family == "state-integration"
        assert challenge.prompt == {"left": left, "right": right, "salt": salt, "instruction": "Return (left + right) * salt."}
        assert challenge.expected == (left + right) * salt
    monkeypatch.undo()
    seen = [StateIntegration().generate() for _ in range(300)]
    assert all(100 <= c.prompt["left"] <= 999 and 100 <= c.prompt["right"] <= 999 and 3 <= c.prompt["salt"] <= 99 for c in seen)
    assert len({(c.prompt["left"], c.prompt["right"], c.prompt["salt"]) for c in seen}) > 250
    assert all("expected" not in c.prompt for c in seen)


def test_aa_011_constraint_revision_applies_a_signed_change(monkeypatch):
    for original, delta, bit in ((10, 1, 0), (99, 20, 1), (50, 7, 0), (50, 7, 1)):
        values = iter((original - 10, delta - 1))
        monkeypatch.setattr(challenges.secrets, "randbelow", lambda _bound, values=values: next(values))
        monkeypatch.setattr(challenges.secrets, "randbits", lambda _bits, bit=bit: bit)
        challenge = ConstraintRevision().generate()
        signed = -delta if bit else delta
        assert challenge.family == "constraint-revision"
        assert challenge.prompt == {"original_limit": original, "revision": signed, "instruction": "Apply the revision and return the new limit."}
        assert challenge.expected == original + signed
    monkeypatch.undo()
    seen = [ConstraintRevision().generate() for _ in range(300)]
    assert all(10 <= c.prompt["original_limit"] <= 99 and 1 <= abs(c.prompt["revision"]) <= 20 for c in seen)
    assert {c.prompt["revision"] > 0 for c in seen} == {True, False}
    assert all(c.expected == c.prompt["original_limit"] + c.prompt["revision"] for c in seen)
