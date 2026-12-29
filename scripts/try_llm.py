"""Run all five scenarios with RG_USE_LLM=1 without approving any actions."""
import os

from runbookguard.engine import Engine
from runbookguard.mockplane import scenario_names


def run_try_llm() -> list[dict]:
    os.environ.setdefault("RG_USE_LLM", "1")
    rows = []
    for name in scenario_names():
        engine = Engine()
        iid = engine.create(name)
        engine.run(iid)
        run = engine.runs[iid]
        inv_events = [e for e in engine.audit.events(iid) if e["stage"] == "investigate"]
        investigator = "unknown"
        fallback_reason = None
        for ev in inv_events:
            if "investigator" in ev["data"]:
                investigator = ev["data"]["investigator"]
            if ev["data"].get("fallback_reason"):
                fallback_reason = ev["data"]["fallback_reason"]
        rows.append({
            "scenario": name,
            "investigator": investigator,
            "expected": run["scenario"]["expected"]["outcome"],
            "got": run["status"],
            "fallback_reason": fallback_reason or "-",
        })
    return rows


if __name__ == "__main__":
    print(f"{'scenario':18}{'investigator':14}{'expected':13}{'got':20}fallback_reason")
    for r in run_try_llm():
        print(f"{r['scenario']:18}{r['investigator']:14}{r['expected']:13}{r['got']:20}{r['fallback_reason']}")
