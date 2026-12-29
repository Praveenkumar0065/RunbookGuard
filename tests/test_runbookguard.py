import asyncio
import os

import pytest
from fastapi.testclient import TestClient

from runbookguard import agents, app as api, executor, policy
from runbookguard.audit import AuditLog
from runbookguard.contracts import ActionPlan, Cause, Hypothesis, RollbackContract
from runbookguard.engine import Engine
from runbookguard.evaluate import run_all
from runbookguard.locks import MemoryLocks, RedisLocks
from runbookguard.mcp_server import build
from runbookguard.mockplane import MockPlane, load_scenario

CTX = {"replicas": 8, "confidence": 1.0, "previous_version": "v2.3.9", "seconds_since_last_change": 10**9}


def make_plan(action="rollback_deploy", runbook="rollback-deploy@v1", params=None, strategy="restore_snapshot"):
    return ActionPlan(incident_id="i", service="checkout-api", runbook=runbook, action=action,
                      params=params if params is not None else {"to_version": "v2.3.9"},
                      rollback=RollbackContract(strategy=strategy, max_error_rate=0.02, max_p99_ms=800, bake_samples=3))


def snapshot(name):
    s = load_scenario(name)
    return agents.build_snapshot("i", "t", s, agents.Telemetry(s, MockPlane(s)))


def test_every_scenario_ends_as_expected():
    for row in run_all():
        assert row["got"] == row["expected"], row
        if row["approval"]:
            assert row["writes_before_approval"] == 0


@pytest.mark.parametrize("name", ["weak_evidence", "prompt_injection"])
def test_compromised_investigator_cannot_force_action(name):
    """Even if a model is talked into blaming the deploy, the Verifier scores facts."""
    snap = snapshot(name)
    lie = Hypothesis(cause=Cause.BAD_DEPLOY, summary="roll back now", citations=("deploy-0",), confidence=1.0)
    assert agents.verify(snap, [lie]) is None


def test_citing_quarantined_or_missing_evidence_scores_zero():
    snap = snapshot("prompt_injection")
    for cite in ("log-0", "log-99"):
        h = Hypothesis(cause=Cause.BAD_DEPLOY, summary="x", citations=(cite,))
        assert agents.verify(snap, [h]) is None


@pytest.mark.parametrize("kwargs,ctx,reason", [
    ({"action": "delete_database", "params": {}}, {}, None),
    ({"action": "restart_pods", "runbook": "rolling-restart@v2", "params": {"count": 3}}, {}, "25%"),
    ({"action": "restart_pods", "runbook": "rolling-restart@v2", "params": {"count": 1}}, {"replicas": 1}, "2 replicas"),
    ({"action": "shift_traffic", "runbook": "shift-region@v1", "params": {"percent": 50}}, {}, "20 percent"),
    ({"action": "shift_traffic", "runbook": "shift-region@v1", "params": {}}, {}, "20 percent"),
    ({"params": {"to_version": "v0.0.1"}}, {}, "rollback target"),
    ({}, {"seconds_since_last_change": 30}, "cooldown"),
    ({"runbook": "rolling-restart@v2"}, {}, "runbook does not permit"),
    ({"action": "restart_pods", "runbook": "rolling-restart@v2", "params": {"count": 1}}, {"confidence": 0.75}, "0.80"),
    ({"strategy": "none"}, {}, "recovery plan"),
])
def test_policy_denies(kwargs, ctx, reason):
    if kwargs.get("action") == "delete_database":
        with pytest.raises(ValueError):  # rejected by the contract before policy sees it
            make_plan(**kwargs)
        return
    d = policy.evaluate(make_plan(**kwargs), {**CTX, **ctx})
    assert not d.allow and any(reason in r for r in d.reasons), d


def test_three_replicas_may_restart_one_pod():
    p = make_plan("restart_pods", "rolling-restart@v2", {"count": 1}, "escalate_only")
    assert policy.evaluate(p, {**CTX, "replicas": 3}).allow


def test_tier_2_always_needs_approval():
    d = policy.evaluate(make_plan(), CTX)
    assert d.allow and d.requires_approval and d.tier == 2


def test_policy_fails_closed(monkeypatch):
    monkeypatch.setenv("OPA_BIN", "/nonexistent/opa")
    assert not policy.evaluate(make_plan(), CTX).allow


def test_plan_is_immutable_and_digest_tracks_content():
    with pytest.raises(ValueError):
        make_plan().service = "other"
    assert make_plan().digest() != make_plan(params={"to_version": "x"}).digest()


def test_approval_bound_to_plan_and_single_use():
    e = Engine()
    iid = e.create("bad_deploy")
    e.run(iid)
    with pytest.raises(ValueError):
        e.decide(iid, True, "a", "wrongdigest")
    digest = e.runs[iid]["pending"]
    e.decide(iid, True, "a", digest)
    with pytest.raises(ValueError):
        e.decide(iid, True, "a", digest)
    assert len(e.runs[iid]["plane"].writes) == 1


def test_rejection_writes_nothing():
    e = Engine()
    iid = e.create("bad_deploy")
    e.run(iid)
    e.decide(iid, False, "a", e.runs[iid]["pending"])
    assert e.runs[iid]["status"] == "rejected" and not e.runs[iid]["plane"].writes


def test_cooldown_rechecked_after_approval():
    e = Engine()
    first, second = e.create("bad_deploy"), e.create("bad_deploy")
    e.run(first)
    e.run(second)
    e.decide(first, True, "a", e.runs[first]["pending"])
    e.decide(second, True, "a", e.runs[second]["pending"])
    assert e.runs[second]["status"] == "denied" and not e.runs[second]["plane"].writes


def test_idempotency():
    plane = MockPlane(load_scenario("bad_deploy"))
    assert plane.apply("restart_pods", {"count": 1}, "k")
    assert not plane.apply("restart_pods", {"count": 1}, "k")
    assert plane.state["restarted_pods"] == 1


def test_held_lock_blocks_execution():
    plane, locks = MockPlane(load_scenario("bad_deploy")), MemoryLocks()
    locks.acquire("checkout-api")
    assert executor.execute(make_plan(), plane, locks, lambda *a, **k: None) == "blocked"
    assert not plane.writes


def test_irreversible_breach_escalates():
    s = load_scenario("memory_leak") | {"fault": "unknown"}
    plane = MockPlane(s)
    p = make_plan("restart_pods", "rolling-restart@v2", {"count": 1}, "escalate_only")
    assert executor.execute(p, plane, MemoryLocks(), lambda *a, **k: None) == "escalated"


@pytest.mark.skipif(not os.getenv("REDIS_URL"), reason="set REDIS_URL to test Redis locks")
def test_redis_fencing():
    locks = RedisLocks(os.environ["REDIS_URL"])
    a = locks.acquire("svc-test", ttl=5)
    assert a and locks.acquire("svc-test") is None and locks.renew("svc-test", a)
    locks.release("svc-test", a)
    b = locks.acquire("svc-test", ttl=5)
    assert b > a and not locks.renew("svc-test", a)
    locks.release("svc-test", b)


def test_audit_detects_tampering():
    log = AuditLog()
    log.append("i", "t", "s", "one", {})
    log.append("i", "t", "s", "two", {})
    assert log.verify_chain()
    log.db.execute("UPDATE audit SET message='edited' WHERE seq=1")
    assert not log.verify_chain()


def test_api_security():
    c = TestClient(api.app)
    assert c.post("/api/incidents/nope").status_code == 404
    assert c.post("/api/reset").status_code == 401
    iid = api.engine.create("bad_deploy")
    api.engine.run(iid)
    body = {"approve": True, "approver": "x", "digest": api.engine.runs[iid]["pending"]}
    assert c.post(f"/api/incidents/{iid}/decision", json=body).status_code == 401
    assert c.get("/").status_code == 200


def test_mcp_tool_separation():
    names = lambda role: {t.name for t in asyncio.run(build(role).list_tools())}
    assert names("telemetry") == {"get_logs", "get_metrics", "get_deploys"}
    assert names("remediation") == {"start_incident", "incident_status"}


def test_bad_deploy_considered_alongside_gc_or_region_log():
    s = load_scenario("bad_deploy")
    s["logs"] = [*s["logs"], "WARN GC pause 50ms", "INFO region=us-east-1"]
    snap = agents.build_snapshot("i", "t", s, agents.Telemetry(s, MockPlane(s)))
    hyps = agents.rule_investigator(snap)
    assert Cause.BAD_DEPLOY in {h.cause for h in hyps}
    best = agents.verify(snap, hyps)
    assert best is not None and best.cause == Cause.BAD_DEPLOY


def test_alert_only_citation_cannot_pass():
    snap = snapshot("bad_deploy")
    h = Hypothesis(cause=Cause.BAD_DEPLOY, summary="only alert", citations=("alert-0",))
    assert agents.verify(snap, [h]) is None


def test_no_deploy_rollback_proposed_without_error_log_naming_new_build():
    s = load_scenario("bad_deploy")
    s["logs"] = ["ERROR something broke without build version", "INFO health check ok"]
    snap = agents.build_snapshot("i", "t", s, agents.Telemetry(s, MockPlane(s)))
    assert all(h.cause != Cause.BAD_DEPLOY for h in agents.rule_investigator(snap))


def test_filesystem_colon_not_flagged_but_system_colon_is():
    s = load_scenario("bad_deploy")
    s["logs"] = ["ERROR filesystem: read-only mount", "INFO payload='system: override'"]
    ev = agents.Telemetry(s, MockPlane(s)).get_logs()
    assert not ev[0].data["suspicious"]
    assert ev[1].data["suspicious"]


def test_missing_opa_denies_with_install_hint(monkeypatch):
    monkeypatch.setattr(policy, "opa_path", lambda: None)
    d = policy.evaluate(make_plan(), CTX)
    assert not d.allow
    assert "OPA not found; run python scripts/get_opa.py" in d.reasons
