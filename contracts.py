from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RiskTier(str, Enum):
    TIER_1 = "tier_1"
    TIER_2 = "tier_2"


class ActionType(str, Enum):
    RESTART = "restart"
    SCALE = "scale"
    ROLLBACK = "rollback"


class EvidenceCitation(BaseModel):
    source: str = Field(min_length=1)
    excerpt: str = Field(min_length=1)
    observed_at: datetime
    uri: str | None = None


class IncidentSnapshot(BaseModel):
    incident_id: str = Field(min_length=1)
    service: str = Field(min_length=1)
    observed_at: datetime
    summary: str = Field(min_length=1)
    slo_breach: bool
    signals: dict[str, float] = Field(default_factory=dict)
    evidence: list[EvidenceCitation] = Field(default_factory=list)


class Hypothesis(BaseModel):
    explanation: str = Field(min_length=1)
    confidence: float = Field(ge=0, le=1)
    evidence: list[EvidenceCitation] = Field(default_factory=list)


class RollbackContract(BaseModel):
    action: ActionType
    target: str = Field(min_length=1)
    verifier: str = Field(min_length=1)
    max_bake_minutes: int = Field(gt=0)


class ActionPlan(BaseModel):
    model_config = ConfigDict(use_enum_values=True)

    action_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    action_type: ActionType
    target: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)
    risk_tier: RiskTier
    blast_radius: int = Field(ge=0)
    cooldown_seconds: int = Field(ge=0)
    lease_lock_key: str = Field(min_length=1)
    approvals: list[str] = Field(default_factory=list)
    verifier_confidence: float = Field(ge=0, le=1)
    verifier_abstained: bool = False
    rollback: RollbackContract

    @field_validator("idempotency_key")
    @classmethod
    def normalize_idempotency_key(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("idempotency_key must not be blank")
        return value


class PolicyDecision(BaseModel):
    allowed: bool
    reasons: list[str] = Field(default_factory=list)
    required_approvals: int = Field(ge=0)
