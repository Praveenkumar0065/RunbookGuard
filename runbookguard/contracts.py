"""Typed, immutable contracts passed between the three planes."""
from __future__ import annotations

import hashlib
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Evidence(Frozen):
    id: str
    kind: Literal["alert", "log", "metric", "deploy", "dependency"]
    text: str
    data: dict = Field(default_factory=dict)


class IncidentSnapshot(Frozen):
    incident_id: str
    trace_id: str
    service: str
    alert: str
    replicas: int = Field(ge=1)
    evidence: tuple[Evidence, ...]


class Cause(str, Enum):
    BAD_DEPLOY = "bad_deploy"
    MEMORY_LEAK = "memory_leak"
    REGIONAL_FAULT = "regional_fault"


class Hypothesis(Frozen):
    cause: Cause
    summary: str
    citations: tuple[str, ...]
    confidence: float = Field(default=0.0, ge=0, le=1)  # set only by the Verifier
    checks: dict[str, bool] = Field(default_factory=dict)


class ActionType(str, Enum):
    ANNOTATE = "annotate"
    RESTART_PODS = "restart_pods"
    SCALE = "scale"
    ROLLBACK_DEPLOY = "rollback_deploy"
    SHIFT_TRAFFIC = "shift_traffic"


class RollbackContract(Frozen):
    strategy: Literal["restore_snapshot", "escalate_only", "none"]
    max_error_rate: float = Field(gt=0, le=1)
    max_p99_ms: float = Field(gt=0)
    bake_samples: int = Field(ge=1, le=60)


class ActionPlan(Frozen):
    incident_id: str
    service: str
    runbook: str
    action: ActionType
    params: dict = Field(default_factory=dict)
    rollback: RollbackContract

    def digest(self) -> str:
        """Approvals bind to this hash, so an edited plan needs a new approval."""
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()[:16]


class PolicyDecision(Frozen):
    allow: bool
    requires_approval: bool
    tier: int
    reasons: tuple[str, ...] = ()
