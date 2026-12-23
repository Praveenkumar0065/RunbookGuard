# RunbookGuard

RunbookGuard is a deterministic incident-response scaffold for the AGENTRA 2K26
hackathon. It separates the workflow into three planes:

- **Perception:** `IncidentSnapshot`, `EvidenceCitation`, and `Hypothesis` capture
  validated incident signals and their evidence.
- **Reasoning:** `src/orchestrator.py` replays incident fixtures through a
  deterministic mock runner.
- **Policy & Execution:** `policy/runbook_policy.rego` documents the OPA policy
  gates, while the mock runner applies the same checks, simulates a bake window,
  rolls back on an SLO breach, and appends JSONL audit records.

## Run

With Python 3.10 or later:

```sh
python -m pip install -r requirements.txt && python -m src.orchestrator
```

By default, the runner replays all files in `fixtures/` and appends one record
per incident to `audit.jsonl`. Pass `--fixtures path/to/file.json` or
`--audit-path path/to/audit.jsonl` to change those defaults. The included
`crashloop.json`, `latency_spike.json`, and `prompt_injection.json` fixtures
demonstrate a successful action, automatic rollback, and verifier-abstention
denial, respectively.

Run the focused tests with `python -m pytest`.

## Third-party AI tools

GitHub Copilot assisted with the scaffold implementation. No third-party AI
service or model is called by this deterministic mock runner. Fixture text is
treated as untrusted evidence; policy decisions are made locally and do not
execute external commands.
