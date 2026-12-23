# RunbookGuard: Incident triage and safe runbook execution

**Track:** Agentic AI and Autonomous Systems / Multi-Agent Collaboration

## Problem
On-call engineers sort noisy alerts, match logs against recent deploys and repeat the same fixes by hand. AI agents could help, but letting a model act directly on production is risky: it can guess wrong, or be steered by text planted in a log.

## Solution
RunbookGuard splits reasoning from permission. An Investigator agent proposes causes and cites evidence. A Verifier scores each cause from factual checks, not from a model's self-reported confidence, and abstains when evidence is weak. A Planner maps the result to a versioned runbook. An OPA policy gate and, for risky changes, a human then decide. The executor locks the service, snapshots it, applies the change once, watches error rate and latency, and undoes or escalates if they breach.

## Key features
- Three risk tiers, with human approval bound to the exact plan
- Blast-radius caps, cooldowns and lease locks with fencing tokens
- Automatic restore for reversible changes; escalation for irreversible ones
- Quarantine of log lines that look like injected instructions (a pattern filter; the policy gate is the real safeguard)
- Policy that denies when it cannot run
- Live console, hash-chained audit log and MCP tool servers

## Impact
The aim is to shorten the path from alert to a safe fix while keeping people in charge of risky changes. We have not measured time saved.

## Results
On five seeded incidents against a mock control plane, all five matched their expected outcome. These are our own fixtures, not an accuracy benchmark.

## Built with
Python, LangGraph, Pydantic, Open Policy Agent, FastAPI, Redis (optional), MCP Python SDK, SQLite, HTML and JavaScript.

## What's next
A local Kubernetes target, a larger independent incident set, real sign-in and persistent state.

## Team (fill in)
| Member | Contribution |
|---|---|
| [NAME] | [CONTRIBUTION] |

## AI attribution
Claude (Anthropic) generated the initial code, tests, documentation, slides and draft demo recording.

## Links (fill in)
- Repository: [URL]
- Demo video: [URL]
