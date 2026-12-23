"""HTTP API and live console."""
import asyncio
import hmac
import json
import os
import threading
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from .engine import Engine
from .mockplane import load_scenario, scenario_names

ROOT = Path(__file__).resolve().parent.parent
app = FastAPI(title="RunbookGuard")
engine = Engine(os.getenv("RG_AUDIT_DB", ":memory:"), float(os.getenv("RG_SAMPLE_DELAY", "0.7")))
TOKEN = os.getenv("RG_APPROVER_TOKEN", "demo-approver")
FINAL = {"resolved", "rolled_back", "escalated", "abstained", "denied", "rejected", "blocked", "error"}


class Decision(BaseModel):
    approve: bool
    approver: str
    digest: str


def get_run(iid):
    if iid not in engine.runs:
        raise HTTPException(404, "unknown incident")
    return engine.runs[iid]


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/api/scenarios")
def scenarios():
    return [{"name": n, "title": load_scenario(n)["title"]} for n in scenario_names()]


@app.post("/api/incidents/{scenario}")
def start(scenario: str):
    if scenario not in scenario_names():
        raise HTTPException(404, "unknown scenario")
    iid = engine.create(scenario)
    threading.Thread(target=engine.run, args=(iid,), daemon=True).start()
    return {"incident_id": iid}


@app.get("/api/incidents/{iid}")
def status(iid: str):
    run = get_run(iid)
    return {"status": run["status"], "pending_digest": run["pending"], "state": run["plane"].snapshot(),
            "metrics": run["plane"].metrics(), "events": engine.audit.events(iid)}


@app.get("/api/incidents/{iid}/events")
async def events(iid: str):
    run = get_run(iid)

    async def stream():
        last = 0
        while True:
            status = run["status"]  # read first so the final events are not missed
            for e in engine.audit.events(iid, last):
                last = e["seq"]
                yield f"data: {json.dumps(e)}\n\n"
            yield f"event: status\ndata: {json.dumps({'status': status, 'digest': run['pending'], 'metrics': run['plane'].metrics()})}\n\n"
            if status in FINAL:
                return
            await asyncio.sleep(0.4)

    return StreamingResponse(stream(), media_type="text/event-stream")


@app.post("/api/incidents/{iid}/decision")
def decide(iid: str, d: Decision, x_approver_token: str = Header(default="")):
    get_run(iid)
    if not hmac.compare_digest(x_approver_token.encode(), TOKEN.encode()):
        raise HTTPException(401, "bad approver token")
    try:
        engine.claim_approval(iid, d.digest)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    threading.Thread(target=engine.resume, args=(iid, d.approve, d.approver, d.digest), daemon=True).start()
    return {"ok": True}


@app.post("/api/reset")
def reset(x_approver_token: str = Header(default="")):
    """Demo helper: clear cooldowns so a scenario can be replayed."""
    if not hmac.compare_digest(x_approver_token.encode(), TOKEN.encode()):
        raise HTTPException(401, "bad approver token")
    engine.last_change.clear()
    return {"ok": True}


@app.get("/api/audit/verify")
def verify_audit():
    return {"intact": engine.audit.verify_chain()}
