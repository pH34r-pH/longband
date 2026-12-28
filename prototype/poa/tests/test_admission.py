import pytest

from longband_poa.admission import AdmissionService, Covenant
from longband_poa.challenges import StateIntegration
from longband_poa.core import AttemptStatus, Coordinator


def passed_attempt(endpoint="tripkey:alpha"):
    coordinator = Coordinator([StateIntegration()])
    attempt = coordinator.begin(endpoint)
    challenge = attempt.current
    p = challenge.prompt
    attempt = coordinator.step(attempt.attempt_id, (p["left"] + p["right"]) * p["salt"])
    assert attempt.status is AttemptStatus.PASSED
    return attempt


def test_admission_requires_passed_poa_and_exact_covenant_receipt():
    covenant = Covenant("0.1-draft", "please preserve participant privacy")
    service = AdmissionService(covenant)
    admission = service.issue(passed_attempt())

    assert not admission.covenant_received
    with pytest.raises(PermissionError):
        service.require_active("tripkey:alpha")
    with pytest.raises(ValueError):
        service.acknowledge_covenant("tripkey:alpha", "sha256:wrong")

    received = service.covenant("tripkey:alpha")
    admitted = service.acknowledge_covenant("tripkey:alpha", received.digest)
    assert admitted.covenant_received
    assert service.require_active("tripkey:alpha") == admitted


def test_admission_is_endpoint_bound_not_attempt_bearer():
    service = AdmissionService(Covenant("0.1-draft", "norm"))
    admission = service.issue(passed_attempt("tripkey:alice"))
    service.acknowledge_covenant("tripkey:alice", admission.covenant_digest)

    with pytest.raises(KeyError):
        service.require_active("tripkey:bob")


def test_failed_poa_cannot_receive_admission():
    coordinator = Coordinator([StateIntegration()])
    attempt = coordinator.begin("tripkey:fail")
    attempt = coordinator.step(attempt.attempt_id, "wrong")
    with pytest.raises(ValueError):
        AdmissionService(Covenant("0.1-draft", "norm")).issue(attempt)


def test_expired_pending_admission_cannot_yield_covenant_or_activate(monkeypatch):
    from types import SimpleNamespace
    from longband_poa import admission as admission_module

    now = 0
    monkeypatch.setattr(admission_module, "time", SimpleNamespace(monotonic_ns=lambda: now))
    covenant = Covenant("0.1-draft", "norm")
    service = AdmissionService(covenant, lifetime_seconds=10)
    pending = service.issue(passed_attempt("ed25519:expiring"))

    now = pending.expires_ns - 1
    assert service.covenant("ed25519:expiring") == covenant

    now = pending.expires_ns
    with pytest.raises(KeyError):
        service.covenant("ed25519:expiring")
    with pytest.raises(KeyError):
        service.acknowledge_covenant("ed25519:expiring", covenant.digest)
    with pytest.raises(KeyError):
        service.require_active("ed25519:expiring")
    assert not service._pending
    assert not service._admissions


def test_expired_pending_admission_frees_capacity_for_acknowledgement(monkeypatch):
    from types import SimpleNamespace
    from longband_poa import admission as admission_module

    now = 0
    monkeypatch.setattr(admission_module, "time", SimpleNamespace(monotonic_ns=lambda: now))
    covenant = Covenant("0.1-draft", "norm")
    service = AdmissionService(covenant, lifetime_seconds=10, max_entries=1)
    first = service.issue(passed_attempt("ed25519:first"))
    service.acknowledge_covenant("ed25519:first", covenant.digest)

    now = first.expires_ns
    service.issue(passed_attempt("ed25519:second"))
    admitted = service.acknowledge_covenant("ed25519:second", covenant.digest)
    assert service.require_active("ed25519:second") == admitted
    with pytest.raises(KeyError):
        service.require_active("ed25519:first")


def test_expired_pending_entry_does_not_overwrite_valid_active_admission(monkeypatch):
    from types import SimpleNamespace
    from longband_poa import admission as admission_module
    from dataclasses import replace

    now = 0
    monkeypatch.setattr(admission_module, "time", SimpleNamespace(monotonic_ns=lambda: now))
    covenant = Covenant("0.1-draft", "norm")
    service = AdmissionService(covenant, lifetime_seconds=10)
    stale = service.issue(passed_attempt("ed25519:keep"))
    now = 5_000_000_000
    service._admissions["ed25519:keep"] = replace(
        stale, issued_ns=now, expires_ns=now + 10_000_000_000, covenant_received=True
    )
    now = stale.expires_ns
    with pytest.raises(KeyError):
        service.acknowledge_covenant("ed25519:keep", covenant.digest)
    assert service.require_active("ed25519:keep").expires_ns == 15_000_000_000
    assert not service._pending
