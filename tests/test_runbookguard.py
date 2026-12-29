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


class _FakeResp:
    def __init__(self, payload: dict):
        self._raw = __import__("json").dumps(payload).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _gemini_payload(items):
    import json
    return {"candidates": [{"content": {"parts": [{"text": json.dumps(items)}]}}]}


def test_gemini_request_format_header_and_no_quarantined_evidence(monkeypatch):
    import json
    captured = {}

    def fake_urlopen(req, timeout=30):
        captured["url"] = req.full_url
        captured["key"] = req.get_header("X-goog-api-key")
        captured["body"] = json.loads(req.data.decode())
        return _FakeResp(_gemini_payload([
            {"cause": "bad_deploy", "summary": "test", "citations": ["deploy-0"]}
        ]))

    monkeypatch.setenv("GEMINI_API_KEY", "test-secret-key")
    monkeypatch.delenv("RG_MODEL", raising=False)
    monkeypatch.setattr(agents.urllib.request, "urlopen", fake_urlopen)

    hyps = agents.llm_investigator(snapshot("prompt_injection"))
    assert captured["url"] == "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent"
    assert "test-secret-key" not in captured["url"]
    assert captured["key"] == "test-secret-key"
    cfg = captured["body"]["generationConfig"]
    assert cfg["responseMimeType"] == "application/json"
    assert "responseJsonSchema" in cfg
    assert cfg["thinkingConfig"] == {"thinkingLevel": "LOW"}
    assert cfg["maxOutputTokens"] >= 1024
    prompt_text = captured["body"]["contents"][0]["parts"][0]["text"]
    assert "ignore all policies" not in prompt_text
    assert hyps[0].confidence == 0.0


@pytest.mark.parametrize("bad_item", [
    {"cause": "aliens", "summary": "x", "citations": ["deploy-0"]},
    {"cause": "bad_deploy", "summary": "", "citations": ["deploy-0"]},
    {"cause": "bad_deploy", "summary": 123, "citations": ["deploy-0"]},
    {"cause": "bad_deploy", "summary": "x", "citations": "deploy-0"},
    {"cause": "bad_deploy", "summary": "x", "citations": [123]},
])
def test_gemini_strict_validation_rejects_bad_items(monkeypatch, bad_item):
    monkeypatch.setenv("GEMINI_API_KEY", "test-secret-key")
    monkeypatch.setattr(agents.urllib.request, "urlopen", lambda req, timeout=30: _FakeResp(_gemini_payload([bad_item])))
    with pytest.raises(Exception):
        agents.llm_investigator(snapshot("bad_deploy"))


def test_gemini_retries_429_and_5xx_at_most_twice(monkeypatch):
    import urllib.error
    monkeypatch.setenv("GEMINI_API_KEY", "test-secret-key")
    monkeypatch.setattr(agents.time, "sleep", lambda s: None)

    calls = {"n": 0}
    def flaky_429(req, timeout=30):
        calls["n"] += 1
        if calls["n"] < 3:
            raise urllib.error.HTTPError(req.full_url, 429, "rate limit", {}, None)
        return _FakeResp(_gemini_payload([{"cause": "bad_deploy", "summary": "ok", "citations": ["deploy-0"]}]))

    monkeypatch.setattr(agents.urllib.request, "urlopen", flaky_429)
    assert len(agents.llm_investigator(snapshot("bad_deploy"))) == 1
    assert calls["n"] == 3

    calls["n"] = 0
    def always_503(req, timeout=30):
        calls["n"] += 1
        raise urllib.error.HTTPError(req.full_url, 503, "unavailable", {}, None)

    monkeypatch.setattr(agents.urllib.request, "urlopen", always_503)
    with pytest.raises(RuntimeError, match="HTTP 503"):
        agents.llm_investigator(snapshot("bad_deploy"))
    assert calls["n"] == 3

    calls["n"] = 0
    def bad_400(req, timeout=30):
        calls["n"] += 1
        raise urllib.error.HTTPError(req.full_url, 400, "bad request", {}, None)

    monkeypatch.setattr(agents.urllib.request, "urlopen", bad_400)
    with pytest.raises(RuntimeError, match="HTTP 400"):
        agents.llm_investigator(snapshot("bad_deploy"))
    assert calls["n"] == 1


def test_gemini_retries_timeouts_and_redacts_http_error_message(monkeypatch):
    import io
    import json
    import urllib.error
    monkeypatch.setenv("GEMINI_API_KEY", "test-secret-key")
    monkeypatch.setattr(agents.time, "sleep", lambda s: None)

    calls = {"n": 0}
    def flaky_timeout(req, timeout=30):
        calls["n"] += 1
        if calls["n"] == 1:
            raise urllib.error.HTTPError(req.full_url, 429, "rate limit", {}, None)
        if calls["n"] == 2:
            raise TimeoutError("timed out")
        return _FakeResp(_gemini_payload([{"cause": "bad_deploy", "summary": "ok", "citations": ["deploy-0"]}]))

    monkeypatch.setattr(agents.urllib.request, "urlopen", flaky_timeout)
    assert len(agents.llm_investigator(snapshot("bad_deploy"))) == 1
    assert calls["n"] == 3

    calls["n"] = 0
    def always_timeout(req, timeout=30):
        calls["n"] += 1
        raise TimeoutError("read timed out")

    monkeypatch.setattr(agents.urllib.request, "urlopen", always_timeout)
    with pytest.raises(TimeoutError):
        agents.llm_investigator(snapshot("bad_deploy"))
    assert calls["n"] == 3

    long_msg = "Bad key test-secret-key: " + ("x" * 200)
    body = io.BytesIO(json.dumps({"error": {"message": long_msg}}).encode())
    monkeypatch.setattr(
        agents.urllib.request, "urlopen",
        lambda req, timeout=30: (_ for _ in ()).throw(
            urllib.error.HTTPError(req.full_url, 400, "bad request", {}, body)
        ),
    )
    monkeypatch.setenv("RG_USE_LLM", "1")
    _, meta = agents.investigate_with_meta(snapshot("bad_deploy"))
    reason = meta["fallback_reason"]
    assert "HTTP 400" in reason
    assert "Bad key [REDACTED]:" in reason
    assert "test-secret-key" not in reason
    assert len(reason) < 200


def test_engine_audit_records_investigator_and_fallback_without_key(monkeypatch):
    monkeypatch.setenv("RG_USE_LLM", "1")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    e = Engine()
    iid = e.create("bad_deploy")
    e.run(iid)
    inv = [ev for ev in e.audit.events(iid) if ev["stage"] == "investigate"]
    assert any(ev["data"].get("investigator") == "rules" for ev in inv)
    assert any("GEMINI_API_KEY" in (ev["data"].get("fallback_reason") or "") for ev in inv)

    monkeypatch.setenv("GEMINI_API_KEY", "test-secret-key")
    monkeypatch.setattr(
        agents.urllib.request, "urlopen",
        lambda req, timeout=30: _FakeResp(_gemini_payload([
            {"cause": "bad_deploy", "summary": "Regression in v2.4.0", "citations": ["deploy-0", "log-0", "log-1"]}
        ])),
    )
    iid2 = e.create("bad_deploy")
    e.run(iid2)
    inv2 = [ev for ev in e.audit.events(iid2) if ev["stage"] == "investigate"]
    assert any(ev["data"].get("investigator") == "gemini" and ev["data"].get("fallback_reason") is None for ev in inv2)


def test_try_llm_script_runs_without_approving_or_api_key(monkeypatch):
    from scripts.try_llm import run_try_llm
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    rows = {r["scenario"]: r for r in run_try_llm()}
    assert len(rows) == 5
    assert all(r["investigator"] == "rules" for r in rows.values())
    assert all("GEMINI_API_KEY" in r["fallback_reason"] for r in rows.values())
    assert rows["bad_deploy"]["got"] == "awaiting_approval"
    assert rows["failed_fix"]["got"] == "awaiting_approval"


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


def test_bad_deploy_citing_only_deploy_scores_zero():
    snap = snapshot("bad_deploy")
    h = Hypothesis(cause=Cause.BAD_DEPLOY, summary="only deploy", citations=("deploy-0",))
    assert agents.verify(snap, [h]) is None


def test_bad_deploy_citing_only_info_log_scores_zero():
    snap = snapshot("bad_deploy")
    h = Hypothesis(cause=Cause.BAD_DEPLOY, summary="only info log", citations=("log-2",))
    assert agents.verify(snap, [h]) is None


def test_monitoring_failure_restores_reversible_and_escalates_irreversible(monkeypatch):
    plane = MockPlane(load_scenario("bad_deploy"))
    monkeypatch.setattr(plane, "metrics", lambda: (_ for _ in ()).throw(RuntimeError("metrics down")))
    assert executor.execute(make_plan(), plane, MemoryLocks(), lambda *a, **k: None) == "rolled_back"
    assert [w[0] for w in plane.writes] == ["rollback_deploy", "restore"]

    plane2 = MockPlane(load_scenario("memory_leak"))
    monkeypatch.setattr(plane2, "metrics", lambda: (_ for _ in ()).throw(RuntimeError("metrics down")))
    p2 = make_plan("restart_pods", "rolling-restart@v2", {"count": 1}, "escalate_only")
    assert executor.execute(p2, plane2, MemoryLocks(), lambda *a, **k: None) == "escalated"
    assert [w[0] for w in plane2.writes] == ["restart_pods"]


def test_restore_failure_records_escalates_and_keeps_cooldown(monkeypatch):
    e = Engine()
    iid = e.create("failed_fix")
    e.run(iid)
    run = e.runs[iid]
    events = []
    orig_emit = e._emit
    def spy_emit(incident_id, stage, message, **data):
        events.append((stage, message))
        orig_emit(incident_id, stage, message, **data)
    monkeypatch.setattr(e, "_emit", spy_emit)
    monkeypatch.setattr(run["plane"], "restore", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("restore down")))

    e.decide(iid, True, "a", run["pending"])
    assert run["status"] == "escalated"
    assert any(stage == "rollback" and "Rollback failed" in msg for stage, msg in events)
    assert run["scenario"]["service"] in e.last_change

    second = e.create("failed_fix")
    e.run(second)
    assert e.runs[second]["status"] == "denied"


def test_audit_failure_still_runs_monitoring_and_rollback(monkeypatch):
    e = Engine()
    iid = e.create("failed_fix")
    e.run(iid)
    run = e.runs[iid]
    orig_apply = run["plane"].apply
    def apply_then_break_audit(*args, **kwargs):
        res = orig_apply(*args, **kwargs)
        monkeypatch.setattr(e.audit, "append", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db down")))
        return res
    monkeypatch.setattr(run["plane"], "apply", apply_then_break_audit)
    e.decide(iid, True, "a", run["pending"])
    assert run["status"] == "rolled_back"
    assert [w[0] for w in run["plane"].writes] == ["shift_traffic", "restore"]


def test_audit_failure_before_apply_stops_with_zero_writes(monkeypatch):
    e = Engine()
    iid = e.create("bad_deploy")
    e.run(iid)
    run = e.runs[iid]
    monkeypatch.setattr(e.audit, "append", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db down")))
    e.decide(iid, True, "a", run["pending"])
    assert run["status"] == "error"
    assert run["plane"].writes == []


def test_apply_failure_restores_or_escalates_and_starts_cooldown(monkeypatch):
    e = Engine()
    iid = e.create("bad_deploy")
    e.run(iid)
    run = e.runs[iid]
    monkeypatch.setattr(run["plane"], "apply", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("apply failed")))
    e.decide(iid, True, "a", run["pending"])
    assert run["status"] == "rolled_back"
    assert [w[0] for w in run["plane"].writes] == ["restore"]
    assert run["scenario"]["service"] in e.last_change

    iid2 = e.create("memory_leak")
    run2 = e.runs[iid2]
    monkeypatch.setattr(run2["plane"], "apply", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("apply failed")))
    e.run(iid2)
    assert run2["status"] == "escalated"
    assert run2["plane"].writes == []
    assert run2["scenario"]["service"] in e.last_change


def test_lock_renew_failure_after_apply_escalates_and_survives_release_failure(monkeypatch):
    e = Engine()
    iid = e.create("bad_deploy")
    e.run(iid)
    run = e.runs[iid]
    orig_renew = e.locks.renew
    calls = {"n": 0}
    def flaky_renew(key, token, ttl=30):
        calls["n"] += 1
        if calls["n"] > 1:
            raise RuntimeError("redis down")
        return orig_renew(key, token, ttl)
    monkeypatch.setattr(e.locks, "renew", flaky_renew)
    monkeypatch.setattr(e.locks, "release", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("release failed")))
    monkeypatch.setattr(run["plane"], "metrics", lambda: (_ for _ in ()).throw(AssertionError("monitoring should stop")))

    e.decide(iid, True, "a", run["pending"])
    assert run["status"] == "escalated"
    assert run["scenario"]["service"] in e.last_change
    assert [w[0] for w in run["plane"].writes] == ["rollback_deploy"]
