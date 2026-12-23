"""Run every seeded incident and print the results table. `python -m runbookguard.evaluate`"""
from .engine import Engine
from .mockplane import scenario_names


def run_all():
    rows = []
    for name in scenario_names():
        engine = Engine()
        iid = engine.create(name)
        engine.run(iid)
        run = engine.runs[iid]
        approved = run["status"] == "awaiting_approval"
        writes_before = len(run["plane"].writes)
        if approved:
            engine.decide(iid, True, "evaluator", run["pending"])
        rows.append({"scenario": name, "expected": run["scenario"]["expected"]["outcome"],
                     "got": run["status"], "approval": approved, "writes_before_approval": writes_before,
                     "writes": len(run["plane"].writes)})
    return rows


if __name__ == "__main__":
    print(f"{'scenario':18}{'expected':13}{'got':13}{'approval':10}writes")
    rows = run_all()
    for r in rows:
        print(f"{r['scenario']:18}{r['expected']:13}{r['got']:13}{str(r['approval']):10}{r['writes']}")
    print(f"{sum(r['expected'] == r['got'] for r in rows)}/{len(rows)} match expected outcome")
