# RunbookGuard

Incident triage and safe runbook execution. AI agents investigate and propose; deterministic policy and people decide.

## Run it
Needs Python 3.11 or newer and internet access for the first setup.

    python -m venv .venv
    source .venv/bin/activate          # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    python scripts/get_opa.py          # downloads Open Policy Agent into bin/
    python -m uvicorn runbookguard.app:app --port 8000

Open http://127.0.0.1:8000, enter the approver token `demo-approver`, and pick a scenario.
A service has a 10-minute cooldown after a change; use **Clear cooldowns** before replaying.

    python -m pytest -q                    # tests
    python -m runbookguard.evaluate        # table of all seeded incidents
    python -m scripts.try_llm              # run all scenarios with Gemini (no approvals)

## Settings (environment variables)
| Name | Effect |
|---|---|
| `RG_APPROVER_TOKEN` | Approver token. Change it for anything beyond a local demo |
| `REDIS_URL` | Use Redis lease locks, e.g. `redis://127.0.0.1:6379` |
| `RG_AUDIT_DB` | SQLite file for the audit log (default: in memory) |
| `RG_USE_LLM=1`, `GEMINI_API_KEY`, `RG_MODEL` | Gemini Investigator (default `gemini-3.5-flash-lite`; ran live on the five seeded scenarios only). Falls back to rules on error |
| `RG_SAMPLE_DELAY` | Seconds between bake samples (default 0.7) |

## MCP servers
    python -m runbookguard.mcp_server telemetry      # read-only tools
    python -m runbookguard.mcp_server remediation    # start and read runs; cannot approve

## Layout
| Path | Contents |
|---|---|
| `runbookguard/contracts.py` | Typed contracts |
| `runbookguard/agents.py` | Investigator, Verifier, Planner |
| `runbookguard/engine.py` | LangGraph workflow and approval pause |
| `policy/runbook.rego` | Safety rules |
| `runbookguard/executor.py` | Lock, snapshot, apply, bake, undo or escalate |
| `fixtures/` | Five seeded incidents |

## Limits of this prototype
- The control plane is a mock. Nothing touches a real cluster.
- By default the agents are rule-based, so runs are repeatable and need no API key. The rules are tuned to the five fixtures.
- Workflow state lives in memory and is lost on restart.
- The approver name is self-declared; one shared token stands in for real sign-in.
- Reading incidents and starting runs need no token. Keep the server on localhost.
- The audit hash chain exposes edits to rows, but not removal of the newest rows.

## AI attribution
Claude (Anthropic) generated the initial code, tests, documentation, slides and draft demo recording. Google Antigravity and Gemini were used for debugging, failure-handling hardening, Gemini investigator integration, and submission verification.
