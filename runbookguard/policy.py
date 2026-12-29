"""Policy gate. Calls OPA and fails closed on any error."""
import json
import os
import shutil
import subprocess
from pathlib import Path

from .contracts import ActionPlan, PolicyDecision

ROOT = Path(__file__).resolve().parent.parent


def opa_path() -> str | None:
    local = ROOT / "bin" / ("opa.exe" if os.name == "nt" else "opa")
    return os.getenv("OPA_BIN") or (str(local) if local.exists() else shutil.which("opa"))


def evaluate(plan: ActionPlan, context: dict) -> PolicyDecision:
    opa = opa_path()
    if not opa:
        return PolicyDecision(allow=False, requires_approval=True, tier=2,
                              reasons=("OPA not found; run python scripts/get_opa.py",))
    try:
        out = subprocess.run(
            [opa, "eval", "--format", "json", "--stdin-input", "--data",
             str(ROOT / "policy" / "runbook.rego"), "data.runbookguard.decision"],
            input=json.dumps({"plan": plan.model_dump(mode="json"), "context": context}),
            capture_output=True, text=True, timeout=10, check=True)
        return PolicyDecision(**json.loads(out.stdout)["result"][0]["expressions"][0]["value"])
    except FileNotFoundError:
        return PolicyDecision(allow=False, requires_approval=True, tier=2,
                              reasons=("OPA not found; run python scripts/get_opa.py",))
    except Exception as exc:
        return PolicyDecision(allow=False, requires_approval=True, tier=2,
                              reasons=(f"policy engine unavailable ({type(exc).__name__}); denied",))
