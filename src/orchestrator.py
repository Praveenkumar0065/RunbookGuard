import argparse
import json
from pathlib import Path
from typing import Any

from contracts import ActionPlan, Hypothesis, IncidentSnapshot, PolicyDecision


TIER_BLAST_RADIUS_CAPS = {"tier_1": 3, "tier_2": 1}
TIER_APPROVAL_COUNTS = {"tier_1": 1, "tier_2": 2}
VERIFIER_CONFIDENCE_THRESHOLD = 0.6


def evaluate_policy(plan: ActionPlan, state: dict[str, bool]) -> PolicyDecision:
    risk_tier = plan.risk_tier.value if hasattr(plan.risk_tier, "value") else plan.risk_tier
    required_approvals = TIER_APPROVAL_COUNTS[risk_tier]
    reasons = []

    if state.get("idempotency_key_used", False):
        reasons.append("idempotency key has already been used")
    if state.get("cooldown_active", False):
        reasons.append("cooldown window is active")
    if not state.get("lease_acquired", False):
        reasons.append("lease lock is not held")
    if plan.blast_radius > TIER_BLAST_RADIUS_CAPS[risk_tier]:
        reasons.append("blast radius exceeds tier cap")
    if plan.verifier_abstained or plan.verifier_confidence < VERIFIER_CONFIDENCE_THRESHOLD:
        reasons.append("verifier abstained or confidence is too low")
    if len(set(plan.approvals)) < required_approvals:
        reasons.append("insufficient approvals")

    return PolicyDecision(
        allowed=not reasons,
        reasons=reasons,
        required_approvals=required_approvals,
    )


def replay_fixture(fixture_path: Path) -> dict[str, Any]:
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    incident = IncidentSnapshot.model_validate(fixture["incident"])
    Hypothesis.model_validate(fixture["hypothesis"])
    plan = ActionPlan.model_validate(fixture["plan"])
    if plan.incident_id != incident.incident_id:
        raise ValueError(f"{fixture_path}: plan incident_id does not match incident")

    decision = evaluate_policy(plan, fixture.get("state", {}))
    result: dict[str, Any] = {
        "incident_id": incident.incident_id,
        "action_id": plan.action_id,
        "policy": decision.model_dump(mode="json"),
        "status": "denied",
        "rollback_triggered": False,
    }

    if decision.allowed:
        if fixture.get("simulation", {}).get("slo_breach_during_bake", False):
            result.update(status="rolled_back", rollback_triggered=True)
        else:
            result["status"] = "completed"

    result["recorded_at"] = incident.observed_at.isoformat()
    return result


def run(fixtures: list[Path], audit_path: Path) -> list[dict[str, Any]]:
    records = [replay_fixture(path) for path in fixtures]
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as audit_file:
        for record in records:
            audit_file.write(json.dumps(record, sort_keys=True) + "\n")
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay RunbookGuard incident fixtures.")
    parser.add_argument(
        "--fixtures",
        nargs="+",
        type=Path,
        default=[Path("fixtures") / name for name in (
            "crashloop.json",
            "latency_spike.json",
            "prompt_injection.json",
        )],
        help="Incident fixture JSON files to replay.",
    )
    parser.add_argument("--audit-path", type=Path, default=Path("audit.jsonl"))
    args = parser.parse_args()

    for record in run(args.fixtures, args.audit_path):
        print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main()
