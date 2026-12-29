"""LangGraph orchestration with a checkpointed pause for human approval."""
from __future__ import annotations

import threading
import time
import uuid
from typing import Any, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from . import agents, contracts, executor, policy
from .audit import AuditLog
from .locks import make_locks
from .mockplane import MockPlane, load_scenario


class State(TypedDict, total=False):
    incident_id: str
    snapshot: Any
    hypotheses: list
    hypothesis: Any
    plan: Any
    decision: Any
    approved: bool
    outcome: str


class Engine:
    def __init__(self, audit_path=":memory:", sample_delay: float = 0.0):
        self.audit = AuditLog(audit_path)
        self.locks = make_locks()
        self.sample_delay = sample_delay
        self.last_change: dict[str, float] = {}
        self.runs: dict[str, dict] = {}
        self._mu = threading.Lock()
        self.graph = self._build()

    def _emit(self, incident_id, stage, message, **data):
        self.audit.append(incident_id, self.runs[incident_id]["trace_id"], stage, message, data)

    def _build(self):
        g = StateGraph(State)
        for name in ("investigate", "verify", "plan", "gate", "approve", "execute"):
            g.add_node(name, getattr(self, f"_{name}"))
        g.add_edge(START, "investigate")
        g.add_edge("investigate", "verify")
        g.add_conditional_edges("verify", lambda s: END if s.get("outcome") else "plan")
        g.add_edge("plan", "gate")
        g.add_conditional_edges("gate", lambda s: END if s.get("outcome") else
                                ("approve" if s["decision"].requires_approval else "execute"))
        g.add_conditional_edges("approve", lambda s: "execute" if s.get("approved") else END)
        g.add_edge("execute", END)
        return g.compile(checkpointer=MemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=[
            (contracts.__name__, n) for n in ("Evidence", "IncidentSnapshot", "Cause", "Hypothesis",
                                              "ActionType", "RollbackContract", "ActionPlan", "PolicyDecision")])))

    def _investigate(self, s: State):
        iid = s["incident_id"]
        run = self.runs[iid]
        tools = agents.Telemetry(run["scenario"], run["plane"])
        snap = agents.build_snapshot(iid, run["trace_id"], run["scenario"], tools)
        for e in snap.evidence:
            if e.data.get("suspicious"):
                self._emit(iid, "investigate", f"Quarantined {e.id}: looks like an injected instruction")
        hyps, meta = agents.investigate_with_meta(snap)
        if meta.get("fallback_reason"):
            self._emit(iid, "investigate",
                       f"Gemini investigator failed ({meta['fallback_reason']}); fell back to rules",
                       **meta)
        self._emit(iid, "investigate",
                   f"Investigator ({meta['investigator']}) used {tools.calls} read-only tool calls and "
                   f"proposed {len(hyps)} hypothesis(es)",
                   hypotheses=[h.summary for h in hyps], **meta)
        return {"snapshot": snap, "hypotheses": hyps}

    def _verify(self, s: State):
        iid = s["incident_id"]
        best = agents.verify(s["snapshot"], s["hypotheses"])
        if best is None:
            self._emit(iid, "verify", "Evidence too weak: abstaining and escalating to a human")
            return {"outcome": "abstained"}
        self._emit(iid, "verify", f"{best.summary}: confidence {best.confidence:.2f}",
                   checks=best.checks, citations=list(best.citations))
        return {"hypothesis": best}

    def _plan(self, s: State):
        iid = s["incident_id"]
        p = agents.plan(s["snapshot"], s["hypothesis"], self.runs[iid]["scenario"])
        self._emit(iid, "plan", f"Runbook {p.runbook}: {p.action.value} {p.params}", digest=p.digest())
        return {"plan": p}

    def context(self, s: State) -> dict:
        run = self.runs[s["incident_id"]]
        last = self.last_change.get(s["plan"].service)
        return {"replicas": s["snapshot"].replicas, "confidence": s["hypothesis"].confidence,
                "previous_version": run["scenario"]["previous_version"],
                "seconds_since_last_change": 10**9 if last is None else time.time() - last}

    def _gate(self, s: State):
        d = policy.evaluate(s["plan"], self.context(s))
        verdict = "DENY" if not d.allow else ("NEEDS APPROVAL" if d.requires_approval else "AUTO-ALLOW")
        self._emit(s["incident_id"], "policy", f"Tier {d.tier}: {verdict}", reasons=list(d.reasons))
        return {"decision": d} if d.allow else {"decision": d, "outcome": "denied"}

    def _approve(self, s: State):
        answer = interrupt({"digest": s["plan"].digest()})
        iid = s["incident_id"]
        if not answer["approve"]:
            self._emit(iid, "approval", f"Rejected by {answer['approver']}")
            return {"approved": False, "outcome": "rejected"}
        self._emit(iid, "approval", f"Approved by {answer['approver']} for plan {answer['digest']}")
        # Conditions may have changed while waiting, so check policy again.
        d = policy.evaluate(s["plan"], self.context(s))
        if not d.allow:
            self._emit(iid, "policy", "Re-check after approval: DENY", reasons=list(d.reasons))
            return {"approved": False, "outcome": "denied"}
        return {"approved": True}

    def _execute(self, s: State):
        iid = s["incident_id"]
        run = self.runs[iid]
        outcome = executor.execute(s["plan"], run["plane"], self.locks,
                                   lambda stage, msg, **d: self._emit(iid, stage, msg, **d),
                                   self.sample_delay)
        if outcome != "blocked":
            self.last_change[s["plan"].service] = time.time()
        return {"outcome": outcome}

    # public API
    def create(self, scenario_name: str) -> str:
        scenario = load_scenario(scenario_name)
        iid = "inc-" + uuid.uuid4().hex[:8]
        self.runs[iid] = {"scenario": scenario, "name": scenario_name, "plane": MockPlane(scenario),
                          "trace_id": uuid.uuid4().hex, "status": "running", "pending": None}
        self._emit(iid, "alert", scenario["alert"], service=scenario["service"])
        return iid

    def _drive(self, iid, payload):
        run = self.runs[iid]
        try:
            result = self.graph.invoke(payload, {"configurable": {"thread_id": iid}, "recursion_limit": 12})
        except Exception as exc:
            run["status"] = "error"
            try:
                self._emit(iid, "error", f"Run failed safely: {type(exc).__name__}: {exc}")
            except Exception as emit_exc:
                print(f"Audit log failed at error ({type(emit_exc).__name__}): {emit_exc}")
            return
        if result.get("__interrupt__"):
            run["pending"] = result["__interrupt__"][0].value["digest"]
            run["status"] = "awaiting_approval"
            self._emit(iid, "approval", "Paused. Waiting for a human to approve.", digest=run["pending"])
        else:
            run["status"] = result["outcome"]
            if result.get("plan") is not None and result["outcome"] not in ("abstained", "denied", "rejected", "blocked"):
                try:
                    self._emit(iid, "done", f"Outcome: {result['outcome']}")
                except Exception as emit_exc:
                    print(f"Audit log failed at done ({type(emit_exc).__name__}): {emit_exc}")
            else:
                self._emit(iid, "done", f"Outcome: {result['outcome']}")

    def run(self, iid: str):
        self._drive(iid, {"incident_id": iid})

    def claim_approval(self, iid: str, digest: str):
        """Atomically consume a pending approval, so a double click cannot run twice."""
        with self._mu:
            run = self.runs[iid]
            if run["status"] != "awaiting_approval" or digest != run["pending"]:
                raise ValueError("no pending approval for that plan")
            run["status"] = "running"

    def resume(self, iid: str, approve: bool, approver: str, digest: str):
        self._drive(iid, Command(resume={"approve": approve, "approver": approver, "digest": digest}))

    def decide(self, iid, approve, approver, digest):
        self.claim_approval(iid, digest)
        self.resume(iid, approve, approver, digest)
