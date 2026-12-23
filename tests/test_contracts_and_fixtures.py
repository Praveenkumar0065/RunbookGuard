import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from contracts import ActionPlan, Hypothesis, IncidentSnapshot
from src.orchestrator import evaluate_policy, replay_fixture, run


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


@pytest.mark.parametrize(
    "fixture_name",
    ["crashloop.json", "latency_spike.json", "prompt_injection.json"],
)
def test_fixtures_validate(fixture_name):
    fixture = json.loads((FIXTURES / fixture_name).read_text(encoding="utf-8"))
    assert IncidentSnapshot.model_validate(fixture["incident"])
    assert Hypothesis.model_validate(fixture["hypothesis"])
    assert ActionPlan.model_validate(fixture["plan"])


def test_contract_rejects_out_of_range_confidence():
    with pytest.raises(ValidationError):
        Hypothesis(explanation="Uncertain", confidence=1.1)


def test_contract_rejects_blank_idempotency_key():
    fixture = json.loads((FIXTURES / "crashloop.json").read_text(encoding="utf-8"))
    fixture["plan"]["idempotency_key"] = "  "

    with pytest.raises(ValidationError):
        ActionPlan.model_validate(fixture["plan"])


def test_replays_cover_success_rollback_and_policy_denial():
    records = {
        path.name: replay_fixture(path)
        for path in FIXTURES.glob("*.json")
    }

    assert records["crashloop.json"]["status"] == "completed"
    assert records["latency_spike.json"]["status"] == "rolled_back"
    assert records["latency_spike.json"]["rollback_triggered"] is True
    assert records["prompt_injection.json"]["status"] == "denied"
    assert "verifier abstained or confidence is too low" in records[
        "prompt_injection.json"
    ]["policy"]["reasons"]


@pytest.mark.parametrize(
    ("state", "changes", "expected_reason"),
    [
        ({"idempotency_key_used": True}, {}, "idempotency key has already been used"),
        ({"cooldown_active": True}, {}, "cooldown window is active"),
        ({"lease_acquired": False}, {}, "lease lock is not held"),
        ({}, {"blast_radius": 4}, "blast radius exceeds tier cap"),
        ({}, {"verifier_abstained": True}, "verifier abstained or confidence is too low"),
        ({}, {"approvals": []}, "insufficient approvals"),
    ],
)
def test_policy_denies_unsafe_actions(state, changes, expected_reason):
    fixture = json.loads((FIXTURES / "crashloop.json").read_text(encoding="utf-8"))
    fixture["plan"].update(changes)
    plan = ActionPlan.model_validate(fixture["plan"])

    decision = evaluate_policy(plan, state)

    assert decision.allowed is False
    assert expected_reason in decision.reasons


def test_policy_requires_distinct_tier_two_approvers():
    fixture = json.loads((FIXTURES / "prompt_injection.json").read_text(encoding="utf-8"))
    fixture["plan"]["verifier_abstained"] = False
    fixture["plan"]["verifier_confidence"] = 0.9
    fixture["plan"]["approvals"] = ["oncall", "oncall"]
    plan = ActionPlan.model_validate(fixture["plan"])

    decision = evaluate_policy(plan, fixture["state"])

    assert decision.required_approvals == 2
    assert "insufficient approvals" in decision.reasons


def test_run_writes_one_audit_record_per_fixture(tmp_path):
    audit_path = tmp_path / "nested" / "audit.jsonl"

    records = run([FIXTURES / "crashloop.json"], audit_path)

    assert len(records) == 1
    assert len(audit_path.read_text(encoding="utf-8").splitlines()) == 1
