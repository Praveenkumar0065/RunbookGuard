"""Mock control plane: a deterministic stand-in for a Kubernetes cluster."""
from __future__ import annotations

import copy
import json
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
HEALTHY = {"error_rate": 0.004, "p99_ms": 180.0, "memory_pct": 45.0}


def load_scenario(name: str) -> dict:
    if name not in scenario_names():  # also blocks path traversal
        raise KeyError(name)
    return json.loads((FIXTURES / f"{name}.json").read_text())


def scenario_names() -> list[str]:
    return sorted(p.stem for p in FIXTURES.glob("*.json"))


class MockPlane:
    def __init__(self, scenario: dict):
        self.scenario = scenario
        self.fault = scenario["fault"]
        self.state = {"version": scenario["version"], "replicas": scenario["replicas"],
                      "traffic_shifted_pct": 0, "restarted_pods": 0}
        self._metrics = dict(scenario["metrics"])
        self.writes: list[tuple[str, dict]] = []
        self._seen: set[str] = set()

    def metrics(self) -> dict:
        return dict(self._metrics)

    def snapshot(self) -> dict:
        return copy.deepcopy(self.state)

    def apply(self, action: str, params: dict, idempotency_key: str) -> bool:
        """Apply a change once. Returns False if the key was already used."""
        if idempotency_key in self._seen:
            return False
        self._seen.add(idempotency_key)
        self.writes.append((action, dict(params)))
        if action == "restart_pods":
            self.state["restarted_pods"] += params["count"]
            if self.fault == "memory_leak":
                self._metrics = dict(HEALTHY)
        elif action == "rollback_deploy":
            self.state["version"] = params["to_version"]
            if self.fault == "bad_deploy":
                self._metrics = dict(HEALTHY)
        elif action == "shift_traffic":
            self.state["traffic_shifted_pct"] += params["percent"]
            if self.fault == "shared_backend":  # the other region shares the broken backend
                self._metrics = {"error_rate": 0.31, "p99_ms": 5200.0, "memory_pct": 58.0}
        elif action == "scale":
            self.state["replicas"] = params["replicas"]
        return True

    def restore(self, snapshot: dict, idempotency_key: str) -> None:
        if idempotency_key in self._seen:
            return
        self._seen.add(idempotency_key)
        self.writes.append(("restore", dict(snapshot)))
        self.state = copy.deepcopy(snapshot)
        self._metrics = dict(self.scenario["metrics"])
